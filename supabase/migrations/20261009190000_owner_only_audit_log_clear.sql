drop policy if exists "Authenticated users can clear project audit logs"
    on public.audit_logs;
drop policy if exists "Project owners can clear audit logs"
    on public.audit_logs;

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

revoke all on function public.is_project_owner(bigint) from public;
grant execute on function public.is_project_owner(bigint) to authenticated;

create policy "Project owners can clear audit logs"
    on public.audit_logs for delete to authenticated
    using (public.is_project_owner(project_id::bigint));

notify pgrst, 'reload schema';
