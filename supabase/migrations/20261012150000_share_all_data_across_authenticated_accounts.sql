-- =============================================================================
-- Migration: Share all project data across authenticated accounts
-- Description: Ensures any signed-in user can access, view, create, edit,
--              and manage all projects, tasks, milestones, team members,
--              issues, reports, diary logs, comments, and audit logs.
-- =============================================================================

-- 1. Helper function: any authenticated user can access any existing project
create or replace function public.user_can_access_project(target_project_id bigint)
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
    select (select auth.uid()) is not null
        and exists (
            select 1
            from public.projects as project
            where project.project_id = target_project_id
        );
$$;

-- 2. Helper function: any authenticated user is treated as a project manager/owner for shared data
create or replace function public.is_project_owner(target_project_id bigint)
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
    select (select auth.uid()) is not null
        and exists (
            select 1
            from public.projects as project
            where project.project_id = target_project_id
        );
$$;

revoke all on function public.user_can_access_project(bigint) from public, anon;
revoke all on function public.is_project_owner(bigint) from public, anon;
grant execute on function public.user_can_access_project(bigint) to authenticated;
grant execute on function public.is_project_owner(bigint) to authenticated;

-- 3. Grants for authenticated users on all tables
grant select, insert, update, delete on public.projects to authenticated;
grant select, insert, update, delete on public.project_shares to authenticated;
grant select, insert, update, delete on public.team_members to authenticated;
grant select, insert, update, delete on public.tasks to authenticated;
grant select, insert, update, delete on public.diary_logs to authenticated;
grant select, insert, update, delete on public.milestones to authenticated;
grant select, insert, update, delete on public.issues to authenticated;
grant select, insert, update, delete on public.weekly_reports to authenticated;
grant select, insert, update, delete on public.project_reports to authenticated;
grant select, insert, update, delete on public.task_comments to authenticated;
grant select, insert, update, delete on public.audit_logs to authenticated;
grant select, insert, update on public.profiles to authenticated;

-- 4. Enable RLS
alter table public.projects enable row level security;
alter table public.team_members enable row level security;
alter table public.tasks enable row level security;
alter table public.diary_logs enable row level security;
alter table public.milestones enable row level security;
alter table public.issues enable row level security;
alter table public.weekly_reports enable row level security;
alter table public.project_reports enable row level security;
alter table public.task_comments enable row level security;
alter table public.audit_logs enable row level security;
alter table public.profiles enable row level security;

-- 5. Drop existing policies on projects
do $$
declare
    policy_row record;
begin
    for policy_row in
        select policy.policyname
        from pg_catalog.pg_policies as policy
        where policy.schemaname = 'public'
            and policy.tablename = 'projects'
    loop
        execute format('drop policy %I on public.projects', policy_row.policyname);
    end loop;
end
$$;

-- Projects policies (all authenticated accounts share projects)
create policy "Authenticated users can view projects"
    on public.projects for select to authenticated
    using (public.user_can_access_project(project_id::bigint));

create policy "Authenticated users can create projects"
    on public.projects for insert to authenticated
    with check (auth.uid() is not null);

create policy "Authenticated users can edit projects"
    on public.projects for update to authenticated
    using (public.user_can_access_project(project_id::bigint))
    with check (public.user_can_access_project(project_id::bigint));

create policy "Authenticated users can delete projects"
    on public.projects for delete to authenticated
    using (public.user_can_access_project(project_id::bigint));

-- 6. Child tables policies
do $$
declare
    target_table text;
    policy_row record;
begin
    foreach target_table in array array[
        'team_members', 'tasks', 'diary_logs', 'milestones', 'issues',
        'weekly_reports', 'project_reports'
    ] loop
        for policy_row in
            select policy.policyname
            from pg_catalog.pg_policies as policy
            where policy.schemaname = 'public'
                and policy.tablename = target_table
        loop
            execute format('drop policy %I on public.%I', policy_row.policyname, target_table);
        end loop;

        execute format(
            'create policy "Authenticated users can manage project data" on public.%I for all to authenticated using (public.user_can_access_project(project_id::bigint)) with check (public.user_can_access_project(project_id::bigint))',
            target_table
        );
    end loop;
end
$$;

-- 7. Task comments policies
do $$
declare
    policy_row record;
begin
    for policy_row in
        select policy.policyname
        from pg_catalog.pg_policies as policy
        where policy.schemaname = 'public'
            and policy.tablename = 'task_comments'
    loop
        execute format('drop policy %I on public.task_comments', policy_row.policyname);
    end loop;
end
$$;

create policy "Authenticated users can view comments"
    on public.task_comments for select to authenticated
    using (public.user_can_access_project(project_id::bigint));

create policy "Authenticated users can add comments"
    on public.task_comments for insert to authenticated
    with check (public.user_can_access_project(project_id::bigint));

create policy "Authenticated users can edit comments"
    on public.task_comments for update to authenticated
    using (public.user_can_access_project(project_id::bigint))
    with check (public.user_can_access_project(project_id::bigint));

create policy "Authenticated users can delete comments"
    on public.task_comments for delete to authenticated
    using (public.user_can_access_project(project_id::bigint));

-- 8. Audit logs policies
do $$
declare
    policy_row record;
begin
    for policy_row in
        select policy.policyname
        from pg_catalog.pg_policies as policy
        where policy.schemaname = 'public'
            and policy.tablename = 'audit_logs'
    loop
        execute format('drop policy %I on public.audit_logs', policy_row.policyname);
    end loop;
end
$$;

create policy "Authenticated users can view audit history"
    on public.audit_logs for select to authenticated
    using (auth.uid() is not null);

create policy "Authenticated users can insert audit history"
    on public.audit_logs for insert to authenticated
    with check (auth.uid() is not null);

create policy "Authenticated users can clear audit history"
    on public.audit_logs for delete to authenticated
    using (auth.uid() is not null);

-- 9. Profiles policies (viewable by all members)
do $$
declare
    policy_row record;
begin
    for policy_row in
        select policy.policyname
        from pg_catalog.pg_policies as policy
        where policy.schemaname = 'public'
            and policy.tablename = 'profiles'
    loop
        execute format('drop policy %I on public.profiles', policy_row.policyname);
    end loop;
end
$$;

create policy "Authenticated users can view profiles"
    on public.profiles for select to authenticated
    using (auth.uid() is not null);

create policy "Users can update their own profile"
    on public.profiles for update to authenticated
    using (user_id = (select auth.uid()))
    with check (user_id = (select auth.uid()));

create policy "Users can insert their own profile"
    on public.profiles for insert to authenticated
    with check (user_id = (select auth.uid()));

-- 10. Reload PostgREST schema cache
notify pgrst, 'reload schema';
