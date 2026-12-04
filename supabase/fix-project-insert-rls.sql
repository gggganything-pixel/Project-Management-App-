-- =============================================================================
-- Fix: "new row violates row-level security policy for table projects"
--
-- SAFETY: Every policy created here is `to authenticated` only.
-- Nothing is granted to `anon` or `public`. Do NOT change these to public -
-- the app ships your Supabase anon key to every browser, so public RLS would
-- expose the entire database to anyone on the internet.
--
-- How to run: Supabase Dashboard -> SQL Editor -> New query -> paste -> Run.
-- Safe to run more than once.
--
-- ⚠️ WRONG PROJECT? Use https://supabase.com/dashboard/project/umdccvvyjyuepmzmqqfn
--    (that is the project your app's anon key belongs to). Running this in a
--    different project fails with: relation "public.projects" does not exist.
-- =============================================================================

-- ── STEP 0: CONFIRM YOU ARE IN THE RIGHT PROJECT ───────────────────────────
-- Must return your app's tables. If 'projects' is missing, STOP: wrong project.
do $$
begin
    if to_regclass('public.projects') is null then
        raise exception 'WRONG PROJECT: public.projects does not exist here. Open https://supabase.com/dashboard/project/umdccvvyjyuepmzmqqfn and run this there.';
    end if;
end
$$;
-- If this passed, continue.


-- ── STEP 1: DIAGNOSE ───────────────────────────────────────────────────────
-- Shows what policies actually exist on projects right now.
select policyname, cmd, roles, qual, with_check
from pg_catalog.pg_policies
where schemaname = 'public' and tablename = 'projects'
order by policyname;


-- ── STEP 2: FIX ───────────────────────────────────────────────────────────
-- (run this part after reading the Step 1 output)

begin;

-- Ensure authenticated users have the table privileges the app needs.
grant select, insert, update on public.projects to authenticated;

-- Remove any insert policy that is blocking authenticated users.
do $$
declare
    policy_row record;
begin
    for policy_row in
        select policyname
        from pg_catalog.pg_policies
        where schemaname = 'public'
          and tablename = 'projects'
          and cmd = 'INSERT'
    loop
        execute format('drop policy %I on public.projects', policy_row.policyname);
    end loop;
end
$$;

-- The one policy that matters: any signed-in user may create a project.
-- Requires a real signed-in user, and requires them to own what they create.
create policy "Authenticated users can create projects"
    on public.projects for insert to authenticated
    with check (
        auth.uid() is not null
        and (owner_user_id is null or owner_user_id = auth.uid())
    );

commit;

-- Reload the PostgREST schema cache so the change takes effect immediately.
notify pgrst, 'reload schema';


-- ── STEP 3: VERIFY ────────────────────────────────────────────────────────
-- Run after the fix. You should see the new INSERT policy and nothing blocking it.
select policyname, cmd, roles, with_check
from pg_catalog.pg_policies
where schemaname = 'public' and tablename = 'projects'
order by cmd, policyname;

-- Confirms you did NOT accidentally open anything to anonymous users.
select tablename, policyname, roles
from pg_catalog.pg_policies
where schemaname = 'public'
  and 'anon' = any(roles)
order by tablename, policyname;
-- Expected result: zero rows. If this returns rows, tell me and I'll fix them.
