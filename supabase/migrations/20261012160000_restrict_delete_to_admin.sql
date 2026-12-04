-- =============================================================================
-- Migration: Restrict DELETE on audit_logs and projects to ADMIN role only
-- Description: Only users whose profile has role = 'ADMIN' may delete audit
--              log entries or projects. All other authenticated users retain
--              SELECT, INSERT, and UPDATE access as before.
--
-- NOTE: is_admin() first checks public.profiles (if it exists). It falls back
--       to checking the role claim stored in auth.users user_metadata so that
--       the function works even if the profiles table has not been created yet.
-- =============================================================================

-- Helper function: returns true when the calling user has ADMIN role.
-- Uses a two-step check so the function is safe even if profiles does not exist.
create or replace function public.is_admin()
returns boolean
language plpgsql
stable
security definer
set search_path = public, pg_temp
as $$
declare
    v_profiles_exist boolean;
    v_is_admin        boolean := false;
begin
    -- Check whether the profiles table exists in the public schema
    select exists (
        select 1
        from pg_catalog.pg_class c
        join pg_catalog.pg_namespace n on n.oid = c.relnamespace
        where n.nspname = 'public'
          and c.relname  = 'profiles'
    ) into v_profiles_exist;

    if v_profiles_exist then
        -- Primary check: profiles.role column
        select exists (
            select 1
            from public.profiles
            where user_id = (select auth.uid())
              and role = 'ADMIN'
        ) into v_is_admin;
    end if;

    -- Fallback: check user_metadata->>'role' stored in auth.users
    if not v_is_admin then
        select coalesce(
            (
                select (raw_user_meta_data ->> 'role') = 'ADMIN'
                from auth.users
                where id = (select auth.uid())
            ),
            false
        ) into v_is_admin;
    end if;

    return v_is_admin;
end;
$$;

revoke all on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;

-- ─────────────────────────────────────────────────────────────────────────────
-- AUDIT LOGS
-- ─────────────────────────────────────────────────────────────────────────────

-- Drop the existing permissive delete policy
drop policy if exists "Authenticated users can clear audit history" on public.audit_logs;

-- Re-create delete policy restricted to ADMIN only
create policy "Admins can delete audit history"
    on public.audit_logs for delete to authenticated
    using (public.is_admin());

-- ─────────────────────────────────────────────────────────────────────────────
-- PROJECTS
-- ─────────────────────────────────────────────────────────────────────────────

-- Drop the existing permissive delete policy
drop policy if exists "Authenticated users can delete projects" on public.projects;

-- Re-create delete policy restricted to ADMIN only
create policy "Admins can delete projects"
    on public.projects for delete to authenticated
    using (public.is_admin());

-- ─────────────────────────────────────────────────────────────────────────────
-- Reload PostgREST schema cache
-- ─────────────────────────────────────────────────────────────────────────────
notify pgrst, 'reload schema';
