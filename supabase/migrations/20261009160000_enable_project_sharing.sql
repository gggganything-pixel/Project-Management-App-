create table if not exists public.project_shares (
    project_id bigint not null references public.projects(project_id) on delete cascade,
    user_id uuid not null references auth.users(id) on delete cascade,
    shared_by uuid not null references auth.users(id),
    created_at timestamptz not null default now(),
    primary key (project_id, user_id)
);

alter table public.project_shares enable row level security;
grant select, delete on public.project_shares to authenticated;

create or replace function public.user_can_access_project(target_project_id bigint)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
    select exists (
        select 1
        from public.projects as project
        where project.project_id = target_project_id
            and project.owner_user_id = (select auth.uid())
    ) or exists (
        select 1
        from public.project_shares as project_share
        where project_share.project_id = target_project_id
            and project_share.user_id = (select auth.uid())
    );
$$;

create or replace function public.is_project_owner(target_project_id bigint)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
    select exists (
        select 1
        from public.projects as project
        where project.project_id = target_project_id
            and project.owner_user_id = (select auth.uid())
    );
$$;

revoke all on function public.user_can_access_project(bigint) from public;
revoke all on function public.is_project_owner(bigint) from public;
grant execute on function public.user_can_access_project(bigint) to authenticated;
grant execute on function public.is_project_owner(bigint) to authenticated;

do $$
declare
    policy_row record;
begin
    for policy_row in
        select policyname
        from pg_policies
        where schemaname = 'public' and tablename = 'projects'
    loop
        execute format('drop policy %I on public.projects', policy_row.policyname);
    end loop;
end
$$;

create policy "Users can view accessible projects"
    on public.projects for select to authenticated
    using (public.user_can_access_project(project_id::bigint));

create policy "Users can create owned projects"
    on public.projects for insert to authenticated
    with check (owner_user_id = (select auth.uid()));

create policy "Collaborators can edit accessible projects"
    on public.projects for update to authenticated
    using (public.user_can_access_project(project_id::bigint))
    with check (public.user_can_access_project(project_id::bigint));

create policy "Owners can delete projects"
    on public.projects for delete to authenticated
    using (owner_user_id = (select auth.uid()));

revoke update on public.projects from authenticated;
grant update (
    project_name, project_code, description, client_name, start_date, end_date,
    status, project_manager_id, objective, progress
) on public.projects to authenticated;

do $$
declare
    table_name text;
    policy_row record;
begin
    foreach table_name in array array[
        'team_members', 'tasks', 'diary_logs', 'milestones', 'issues',
        'weekly_reports', 'task_comments', 'audit_logs'
    ] loop
        for policy_row in
            select policyname
            from pg_policies
            where schemaname = 'public' and tablename = table_name
        loop
            execute format('drop policy %I on public.%I', policy_row.policyname, table_name);
        end loop;
        execute format(
            'create policy "Collaborators can manage accessible project data" on public.%I for all to authenticated using (public.user_can_access_project(project_id::bigint)) with check (public.user_can_access_project(project_id::bigint))',
            table_name
        );
    end loop;
end
$$;

create policy "Project owners can list shares"
    on public.project_shares for select to authenticated
    using (public.is_project_owner(project_id::bigint));

create policy "Project owners can revoke shares"
    on public.project_shares for delete to authenticated
    using (public.is_project_owner(project_id::bigint));

create or replace function public.share_project_with_email(
    target_project_id bigint,
    target_email text
)
returns uuid
language plpgsql
security definer
set search_path = public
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
set search_path = public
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

revoke all on function public.share_project_with_email(bigint, text) from public;
revoke all on function public.list_project_shares(bigint) from public;
grant execute on function public.share_project_with_email(bigint, text) to authenticated;
grant execute on function public.list_project_shares(bigint) to authenticated;

notify pgrst, 'reload schema';
