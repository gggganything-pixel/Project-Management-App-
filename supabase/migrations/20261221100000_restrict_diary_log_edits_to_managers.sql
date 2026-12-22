-- Team members may add diary entries, but only Project Managers and Admins
-- may edit or delete existing entries.

create or replace function public.is_project_manager_or_admin()
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
    select exists (
        select 1
        from public.profiles
        where user_id = (select auth.uid())
          and role in ('PROJECT_MANAGER', 'ADMIN')
    );
$$;

revoke all on function public.is_project_manager_or_admin() from public, anon;
grant execute on function public.is_project_manager_or_admin() to authenticated;

do $$
declare
    policy_row record;
begin
    for policy_row in
        select policy.policyname
        from pg_catalog.pg_policies as policy
        where policy.schemaname = 'public'
            and policy.tablename = 'diary_logs'
    loop
        execute format('drop policy %I on public.diary_logs', policy_row.policyname);
    end loop;
end
$$;

create policy "Authenticated users can view diary entries"
    on public.diary_logs for select to authenticated
    using (public.user_can_access_project(project_id::bigint));

create policy "Authenticated users can add diary entries"
    on public.diary_logs for insert to authenticated
    with check (public.user_can_access_project(project_id::bigint));

create policy "Project Managers and Admins can edit diary entries"
    on public.diary_logs for update to authenticated
    using (
        public.user_can_access_project(project_id::bigint)
        and public.is_project_manager_or_admin()
    )
    with check (
        public.user_can_access_project(project_id::bigint)
        and public.is_project_manager_or_admin()
    );

create policy "Project Managers and Admins can delete diary entries"
    on public.diary_logs for delete to authenticated
    using (
        public.user_can_access_project(project_id::bigint)
        and public.is_project_manager_or_admin()
    );

notify pgrst, 'reload schema';
