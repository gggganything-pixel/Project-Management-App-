create or replace function public.user_can_access_project(target_project_id bigint)
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
    select (select auth.uid()) is not null
        and (
            exists (
                select 1
                from public.projects as project
                where project.project_id = target_project_id
                    and project.owner_user_id = (select auth.uid())
            )
            or exists (
                select 1
                from public.project_shares as project_share
                where project_share.project_id = target_project_id
                    and project_share.user_id = (select auth.uid())
            )
        );
$$;

create or replace function public.is_project_owner(target_project_id bigint)
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
    select exists (
        select 1
        from public.projects as project
        where project.project_id = target_project_id
            and project.owner_user_id = (select auth.uid())
    );
$$;

revoke all on function public.user_can_access_project(bigint) from public, anon;
revoke all on function public.is_project_owner(bigint) from public, anon;
grant execute on function public.user_can_access_project(bigint) to authenticated;
grant execute on function public.is_project_owner(bigint) to authenticated;

alter table public.projects enable row level security;
alter table public.project_shares enable row level security;
alter table public.profiles enable row level security;

do $$
declare
    target_table text;
begin
    foreach target_table in array array[
        'projects', 'project_shares', 'team_members', 'tasks', 'diary_logs',
        'milestones', 'issues', 'weekly_reports', 'project_reports',
        'task_comments', 'audit_logs'
    ] loop
        execute format('revoke all on public.%I from public, anon', target_table);
    end loop;
end
$$;

do $$
declare
    target_table text;
    policy_row record;
begin
    foreach target_table in array array[
        'projects', 'project_shares', 'team_members', 'tasks', 'diary_logs',
        'milestones', 'issues', 'weekly_reports', 'project_reports',
        'task_comments', 'audit_logs', 'profiles'
    ] loop
        for policy_row in
            select policy.policyname
            from pg_catalog.pg_policies as policy
            where policy.schemaname = 'public'
                and policy.tablename = target_table
        loop
            execute format('drop policy %I on public.%I', policy_row.policyname, target_table);
        end loop;
    end loop;
end
$$;

create policy "Project members can view projects"
    on public.projects for select to authenticated
    using (public.user_can_access_project(project_id::bigint));

create policy "Authenticated users can create owned projects"
    on public.projects for insert to authenticated
    with check (owner_user_id = (select auth.uid()));

create policy "Project members can edit projects"
    on public.projects for update to authenticated
    using (public.user_can_access_project(project_id::bigint))
    with check (public.user_can_access_project(project_id::bigint));

create policy "Only project owners can delete projects"
    on public.projects for delete to authenticated
    using (public.is_project_owner(project_id::bigint));

create or replace function public.prevent_project_owner_change()
returns trigger
language plpgsql
set search_path = public, pg_temp
as $$
begin
    if (select auth.uid()) is not null
        and (
            new.owner_user_id is distinct from old.owner_user_id
            or new.project_id is distinct from old.project_id
        ) then
        raise exception 'Project ownership and identifier cannot be changed by an account member.';
    end if;
    return new;
end;
$$;

revoke all on function public.prevent_project_owner_change() from public, anon, authenticated;
drop trigger if exists prevent_project_owner_change on public.projects;
create trigger prevent_project_owner_change
    before update on public.projects
    for each row execute function public.prevent_project_owner_change();

revoke all on public.profiles from public, anon, authenticated;
grant select, insert, update on public.profiles to authenticated;

create policy "Users can view their own profile"
    on public.profiles for select to authenticated
    using (user_id = (select auth.uid()));

create policy "Users can create their own member profile"
    on public.profiles for insert to authenticated
    with check (
        user_id = (select auth.uid())
        and role = 'TEAM_MEMBER'
    );

create policy "Users can update their own profile"
    on public.profiles for update to authenticated
    using (user_id = (select auth.uid()))
    with check (user_id = (select auth.uid()));

create or replace function public.prevent_profile_role_escalation()
returns trigger
language plpgsql
set search_path = public, pg_temp
as $$
begin
    if (select auth.uid()) is not null then
        if TG_OP = 'INSERT' and new.role is distinct from 'TEAM_MEMBER' then
            raise exception 'Profile role must remain TEAM_MEMBER.';
        elsif TG_OP = 'UPDATE' and new.role is distinct from old.role then
            raise exception 'Profile role cannot be changed by the account owner.';
        end if;
    end if;
    return new;
end;
$$;

revoke all on function public.prevent_profile_role_escalation() from public, anon, authenticated;
drop trigger if exists prevent_profile_role_escalation on public.profiles;
create trigger prevent_profile_role_escalation
    before insert or update on public.profiles
    for each row execute function public.prevent_profile_role_escalation();

create or replace function public.set_task_comment_author()
returns trigger
language plpgsql
set search_path = public, pg_temp
as $$
declare
    actor_id uuid := auth.uid();
    actor_name text;
begin
    if actor_id is not null then
        select coalesce(
            nullif(profile.full_name, ''),
            nullif(auth.jwt() -> 'user_metadata' ->> 'full_name', ''),
            'Project member'
        )
        into actor_name
        from (select 1) as singleton
        left join public.profiles as profile on profile.user_id = actor_id;

        new.user_id := actor_id;
        new.author := actor_name;
    end if;
    return new;
end;
$$;

revoke all on function public.set_task_comment_author() from public, anon, authenticated;
drop trigger if exists set_task_comment_author on public.task_comments;
create trigger set_task_comment_author
    before insert or update on public.task_comments
    for each row execute function public.set_task_comment_author();

do $$
begin
    if to_regclass('public.users') is not null then
        execute 'alter table public.users enable row level security';
        execute 'revoke all on public.users from public, anon, authenticated';
    end if;
end
$$;

do $$
declare
    target_table text;
begin
    foreach target_table in array array[
        'team_members', 'tasks', 'diary_logs', 'milestones', 'issues',
        'weekly_reports', 'project_reports'
    ] loop
        execute format(
            'create policy "Project members can manage project data" on public.%I for all to authenticated using (public.user_can_access_project(project_id::bigint)) with check (public.user_can_access_project(project_id::bigint))',
            target_table
        );
    end loop;
end
$$;

create policy "Project members can view comments"
    on public.task_comments for select to authenticated
    using (public.user_can_access_project(project_id::bigint));

create policy "Users can add comments as themselves"
    on public.task_comments for insert to authenticated
    with check (
        public.user_can_access_project(project_id::bigint)
        and user_id = (select auth.uid())
    );

create policy "Users can edit their own comments"
    on public.task_comments for update to authenticated
    using (
        public.user_can_access_project(project_id::bigint)
        and user_id = (select auth.uid())
    )
    with check (
        public.user_can_access_project(project_id::bigint)
        and user_id = (select auth.uid())
    );

create policy "Comment authors and project owners can delete comments"
    on public.task_comments for delete to authenticated
    using (
        public.user_can_access_project(project_id::bigint)
        and (
            user_id = (select auth.uid())
            or public.is_project_owner(project_id::bigint)
        )
    );

create policy "Project owners can manage project shares"
    on public.project_shares for select to authenticated
    using (public.is_project_owner(project_id::bigint));

create policy "Project owners can revoke project shares"
    on public.project_shares for delete to authenticated
    using (public.is_project_owner(project_id::bigint));

revoke insert, update on public.project_shares from anon, authenticated;

create policy "Project members and owners can view audit history"
    on public.audit_logs for select to authenticated
    using (
        public.user_can_access_project(project_id::bigint)
        or project_owner_id = (select auth.uid())
    );

create policy "Only project owners can clear audit history"
    on public.audit_logs for delete to authenticated
    using (
        public.is_project_owner(project_id::bigint)
        or project_owner_id = (select auth.uid())
    );

create or replace function public.share_project_with_email(
    target_project_id bigint,
    target_email text
)
returns uuid
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    matched_user_id uuid;
    matching_accounts integer;
begin
    if auth.uid() is null or not public.is_project_owner(target_project_id) then
        raise exception 'Only the project owner can share this project.';
    end if;

    if nullif(btrim(target_email), '') is null then
        raise exception 'Enter the email address of an existing account.';
    end if;

    select count(distinct profile.user_id), min(profile.user_id::text)::uuid
    into matching_accounts, matched_user_id
    from public.profiles as profile
    where lower(btrim(profile.email)) = lower(btrim(target_email))
        and profile.user_id is not null;

    if matching_accounts = 0 then
        raise exception 'No registered account was found for that email address.';
    elsif matching_accounts > 1 then
        raise exception 'That email matches more than one account; project was not shared.';
    elsif matched_user_id = auth.uid() then
        raise exception 'This project is already available to its owner.';
    end if;

    insert into public.project_shares (project_id, user_id, shared_by)
    values (target_project_id, matched_user_id, auth.uid())
    on conflict (project_id, user_id) do nothing;

    return matched_user_id;
end;
$$;

create or replace function public.list_project_shares(target_project_id bigint)
returns table (user_id uuid, email text, full_name text, created_at timestamptz)
language plpgsql
security definer
set search_path = public, pg_temp
as $$
begin
    if auth.uid() is null or not public.is_project_owner(target_project_id) then
        raise exception 'Only the project owner can view project shares.';
    end if;

    return query
    select
        project_share.user_id,
        profile.email,
        profile.full_name,
        project_share.created_at
    from public.project_shares as project_share
    left join public.profiles as profile on profile.user_id = project_share.user_id
    where project_share.project_id = target_project_id
    order by project_share.created_at, profile.email;
end;
$$;

revoke all on function public.share_project_with_email(bigint, text) from public, anon;
revoke all on function public.list_project_shares(bigint) from public, anon;
grant execute on function public.share_project_with_email(bigint, text) to authenticated;
grant execute on function public.list_project_shares(bigint) to authenticated;

notify pgrst, 'reload schema';
