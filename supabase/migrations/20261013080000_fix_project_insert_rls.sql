-- =============================================================================
-- DIAGNOSTIC + FIX for: "new row violates row level security policy for table projects"
--
-- RUN EACH STEP SEPARATELY in Supabase SQL Editor → paste one block → Run.
-- Do NOT run all at once. Read the output of each step before continuing.
-- =============================================================================
-- ─────────────────────────────────────────────────────────────────────────────
-- STEP 1: DIAGNOSE (run this alone first, share the output)
-- What INSERT policies exist? What grants? What triggers?
-- ─────────────────────────────────────────────────────────────────────────────
select 'POLICY' as kind,
    policyname as name,
    cmd,
    roles::text,
    qual as using_expr,
    with_check
from pg_catalog.pg_policies
where schemaname = 'public'
    and tablename = 'projects'
union all
select 'TRIGGER',
    trigger_name,
    event_manipulation,
    action_timing,
    '',
    ''
from information_schema.triggers
where event_object_schema = 'public'
    and event_object_table = 'projects'
order by kind,
    name;
-- Also check: does auth.uid() work at all?
select auth.uid() as my_uid,
    current_role;
-- ─────────────────────────────────────────────────────────────────────────────
-- STEP 2: MINIMAL FIX (run after Step 1 -- this uses "with check (true)" to
-- isolate whether the problem is the policy condition vs something else)
-- ─────────────────────────────────────────────────────────────────────────────
do $$
declare p record;
begin for p in
select policyname
from pg_catalog.pg_policies
where schemaname = 'public'
    and tablename = 'projects'
    and cmd = 'INSERT' loop execute format(
        'drop policy %I on public.projects',
        p.policyname
    );
raise notice 'Dropped INSERT policy: %',
p.policyname;
end loop;
end $$;
grant select,
    insert,
    update on public.projects to authenticated;
-- Maximally permissive: any authenticated user can insert any row.
-- If this STILL fails -> the problem is not the INSERT policy (deeper issue).
-- If this PASSES -> problem was owner_user_id mismatch or null auth.uid().
create policy "Authenticated users can create projects" on public.projects for
insert to authenticated with check (true);
notify pgrst,
'reload schema';
-- ─────────────────────────────────────────────────────────────────────────────
-- STEP 3: RESTORE OWNER CHECK (only run after Step 2 confirms insert works)
-- This re-adds the security requirement that owner_user_id = the logged-in user.
-- ─────────────────────────────────────────────────────────────────────────────
drop policy if exists "Authenticated users can create projects" on public.projects;
create policy "Authenticated users can create projects" on public.projects for
insert to authenticated with check (
        owner_user_id = (
            select auth.uid()
        )
    );
notify pgrst,
'reload schema';
-- ─────────────────────────────────────────────────────────────────────────────
-- STEP 4: VERIFY FINAL STATE
-- ─────────────────────────────────────────────────────────────────────────────
select policyname,
    cmd,
    roles,
    with_check
from pg_catalog.pg_policies
where schemaname = 'public'
    and tablename = 'projects'
order by cmd,
    policyname;
-- Must return ZERO rows (no anonymous access)
select tablename,
    policyname,
    roles
from pg_catalog.pg_policies
where schemaname = 'public'
    and 'anon' = any(roles)
order by tablename;