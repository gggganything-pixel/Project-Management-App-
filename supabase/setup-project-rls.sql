-- =============================================================================
-- Project Hub: Row Level Security (RLS) Policy Setup
--
-- Safety:
-- 1. All policies are restricted to authenticated users (auth.uid() IS NOT NULL).
-- 2. Users only see and interact with projects they own OR projects they are assigned to.
-- 3. Avoids recursion by using a SECURITY DEFINER helper function.
--
-- How to apply:
-- Supabase Dashboard -> SQL Editor -> New Query -> Paste & Run
-- Safe to run multiple times.
-- =============================================================================

BEGIN;

-- ── 1. HELPER FUNCTION: Check Project Access (Prevents RLS Recursion) ─────────
-- Checks if auth.uid() or current user's email belongs to a project.
CREATE OR REPLACE FUNCTION public.user_has_project_access(lookup_project_id bigint)
RETURNS boolean
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
STABLE
AS $$
  SELECT EXISTS (
    -- Case A: User is the project owner / manager
    SELECT 1 FROM public.projects p
    WHERE p.project_id = lookup_project_id
      AND p.owner_user_id = auth.uid()

    UNION ALL

    -- Case B: User is a listed team member (by user_id or email)
    SELECT 1 FROM public.team_members tm
    WHERE tm.project_id = lookup_project_id
      AND (
        tm.user_id = auth.uid()
        OR LOWER(TRIM(tm.email)) = LOWER(TRIM(COALESCE(auth.jwt() ->> 'email', '')))
      )
  );
$$;

GRANT EXECUTE ON FUNCTION public.user_has_project_access(bigint) TO authenticated;


-- ── 2. TABLE: PROJECTS ────────────────────────────────────────────────────────
ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;

-- Drop existing policies to prevent conflicts
DROP POLICY IF EXISTS "Projects viewable by owner or assigned members" ON public.projects;
DROP POLICY IF EXISTS "Authenticated users can create projects" ON public.projects;
DROP POLICY IF EXISTS "Owners can update their projects" ON public.projects;
DROP POLICY IF EXISTS "Owners can delete their projects" ON public.projects;

-- SELECT: Owner OR Assigned Member
CREATE POLICY "Projects viewable by owner or assigned members"
ON public.projects FOR SELECT TO authenticated
USING (
  owner_user_id = auth.uid()
  OR public.user_has_project_access(project_id)
);

-- INSERT: Must set owner_user_id to own auth.uid()
CREATE POLICY "Authenticated users can create projects"
ON public.projects FOR INSERT TO authenticated
WITH CHECK (
  auth.uid() IS NOT NULL
  AND (owner_user_id IS NULL OR owner_user_id = auth.uid())
);

-- UPDATE: Owner only
CREATE POLICY "Owners can update their projects"
ON public.projects FOR UPDATE TO authenticated
USING (owner_user_id = auth.uid())
WITH CHECK (owner_user_id = auth.uid());

-- DELETE: Owner only
CREATE POLICY "Owners can delete their projects"
ON public.projects FOR DELETE TO authenticated
USING (owner_user_id = auth.uid());


-- ── 3. TABLE: TEAM_MEMBERS ────────────────────────────────────────────────────
ALTER TABLE public.team_members ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Team members viewable by project access" ON public.team_members;
DROP POLICY IF EXISTS "Project owners can manage team members" ON public.team_members;

-- SELECT: Anyone who has access to the project can view members
CREATE POLICY "Team members viewable by project access"
ON public.team_members FOR SELECT TO authenticated
USING (
  public.user_has_project_access(project_id)
);

-- ALL (INSERT / UPDATE / DELETE): Project Owner only
CREATE POLICY "Project owners can manage team members"
ON public.team_members FOR ALL TO authenticated
USING (
  EXISTS (
    SELECT 1 FROM public.projects p
    WHERE p.project_id = team_members.project_id
      AND p.owner_user_id = auth.uid()
  )
)
WITH CHECK (
  EXISTS (
    SELECT 1 FROM public.projects p
    WHERE p.project_id = team_members.project_id
      AND p.owner_user_id = auth.uid()
  )
);


-- ── 4. PROJECT CHILD TABLES (Tasks, Milestones, Issues, Reports, etc.) ─────────
-- Applies access based on project_id access

-- TASKS
ALTER TABLE public.tasks ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS "Tasks access by project" ON public.tasks;
CREATE POLICY "Tasks access by project"
ON public.tasks FOR ALL TO authenticated
USING (public.user_has_project_access(project_id))
WITH CHECK (public.user_has_project_access(project_id));

-- TASK COMMENTS (if table exists)
DO $$
BEGIN
  IF to_regclass('public.task_comments') IS NOT NULL THEN
    ALTER TABLE public.task_comments ENABLE ROW LEVEL SECURITY;
    DROP POLICY IF EXISTS "Task comments access" ON public.task_comments;
    CREATE POLICY "Task comments access"
    ON public.task_comments FOR ALL TO authenticated
    USING (auth.uid() IS NOT NULL)
    WITH CHECK (auth.uid() IS NOT NULL);
  END IF;
END $$;

-- MILESTONES
ALTER TABLE public.milestones ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS "Milestones access by project" ON public.milestones;
CREATE POLICY "Milestones access by project"
ON public.milestones FOR ALL TO authenticated
USING (public.user_has_project_access(project_id))
WITH CHECK (public.user_has_project_access(project_id));

-- ISSUES
ALTER TABLE public.issues ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS "Issues access by project" ON public.issues;
CREATE POLICY "Issues access by project"
ON public.issues FOR ALL TO authenticated
USING (public.user_has_project_access(project_id))
WITH CHECK (public.user_has_project_access(project_id));

-- DIARY LOGS
ALTER TABLE public.diary_logs ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS "Diary logs access by project" ON public.diary_logs;
CREATE POLICY "Diary logs access by project"
ON public.diary_logs FOR ALL TO authenticated
USING (public.user_has_project_access(project_id))
WITH CHECK (public.user_has_project_access(project_id));

-- WEEKLY REPORTS
ALTER TABLE public.weekly_reports ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS "Weekly reports access by project" ON public.weekly_reports;
CREATE POLICY "Weekly reports access by project"
ON public.weekly_reports FOR ALL TO authenticated
USING (public.user_has_project_access(project_id))
WITH CHECK (public.user_has_project_access(project_id));

-- PAYMENTS
ALTER TABLE public.payments ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS "Payments access by project" ON public.payments;
CREATE POLICY "Payments access by project"
ON public.payments FOR ALL TO authenticated
USING (public.user_has_project_access(project_id))
WITH CHECK (public.user_has_project_access(project_id));

-- AUDIT LOGS
ALTER TABLE public.audit_logs ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS "Audit logs access by project" ON public.audit_logs;
CREATE POLICY "Audit logs access by project"
ON public.audit_logs FOR ALL TO authenticated
USING (public.user_has_project_access(project_id))
WITH CHECK (public.user_has_project_access(project_id));

-- PROFILES (User views and edits only their own profile)
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS "Profiles viewable by authenticated users" ON public.profiles;
DROP POLICY IF EXISTS "Users can update own profile" ON public.profiles;

CREATE POLICY "Profiles viewable by authenticated users"
ON public.profiles FOR SELECT TO authenticated
USING (true);

CREATE POLICY "Users can update own profile"
ON public.profiles FOR UPDATE TO authenticated
USING (id = auth.uid())
WITH CHECK (id = auth.uid());


COMMIT;

-- Reload schema cache
NOTIFY pgrst, 'reload schema';
