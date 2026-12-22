-- Project Managers have the same application permissions as Admins.
-- Update the shared helper used by the existing delete policies.
create or replace function public.is_admin()
returns boolean
language plpgsql
stable
security definer
set search_path = public, pg_temp
as $$
declare
    v_profiles_exist boolean;
    v_has_admin_privileges boolean := false;
begin
    select exists (
        select 1
        from pg_catalog.pg_class c
        join pg_catalog.pg_namespace n on n.oid = c.relnamespace
        where n.nspname = 'public'
          and c.relname = 'profiles'
    ) into v_profiles_exist;

    if v_profiles_exist then
        select exists (
            select 1
            from public.profiles
            where user_id = (select auth.uid())
              and role in ('ADMIN', 'PROJECT_MANAGER')
        ) into v_has_admin_privileges;
    end if;

    if not v_has_admin_privileges then
        select coalesce(
            (
                select raw_user_meta_data ->> 'role' in ('ADMIN', 'PROJECT_MANAGER')
                from auth.users
                where id = (select auth.uid())
            ),
            false
        ) into v_has_admin_privileges;
    end if;

    return v_has_admin_privileges;
end;
$$;

notify pgrst, 'reload schema';
