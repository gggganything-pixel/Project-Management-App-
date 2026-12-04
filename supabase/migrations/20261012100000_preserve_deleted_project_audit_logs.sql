alter table public.audit_logs
    add column if not exists project_name_snapshot text,
    add column if not exists project_owner_id uuid,
    add column if not exists project_deleted_at timestamptz;

alter table public.audit_logs enable row level security;
grant select, delete on public.audit_logs to authenticated;
revoke insert, update on public.audit_logs from authenticated;

do $$
declare
    project_id_attnum smallint;
    constraint_row record;
begin
    select attnum
    into project_id_attnum
    from pg_attribute
    where attrelid = 'public.audit_logs'::regclass
        and attname = 'project_id'
        and not attisdropped;

    for constraint_row in
        select constraint_name.conname
        from pg_constraint as constraint_name
        where constraint_name.conrelid = 'public.audit_logs'::regclass
            and constraint_name.contype = 'f'
            and constraint_name.conkey = array[project_id_attnum]::smallint[]
    loop
        execute format('alter table public.audit_logs drop constraint %I', constraint_row.conname);
    end loop;
end
$$;

update public.audit_logs as audit
set project_name_snapshot = project.project_name,
    project_owner_id = project.owner_user_id
from public.projects as project
where project.project_id = audit.project_id
    and (audit.project_name_snapshot is null or audit.project_owner_id is null);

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

do $$
declare
    policy_row record;
begin
    for policy_row in
        select policyname
        from pg_policies
        where schemaname = 'public' and tablename = 'audit_logs'
    loop
        execute format('drop policy %I on public.audit_logs', policy_row.policyname);
    end loop;
end
$$;

create policy "Authenticated users can view project audit logs"
    on public.audit_logs for select to authenticated
    using ((select auth.uid()) is not null);

create policy "Project owners can clear audit logs"
    on public.audit_logs for delete to authenticated
    using (
        public.is_project_owner(project_id::bigint)
        or project_owner_id = (select auth.uid())
    );

create or replace function public.capture_project_audit_log()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    actor_id uuid := auth.uid();
    actor_name text;
    current_row jsonb;
    previous_row jsonb;
    target_project_id bigint;
    project_name_snapshot text;
    project_owner_id uuid;
    project_deleted_at timestamptz;
    project_exists boolean := false;
    snapshot_found boolean := false;
    entry_name text;
    changed_fields text[];
    entry_action text;
    entry_meta jsonb;
    entity_name text;
begin
    if actor_id is null then
        if TG_OP = 'DELETE' then
            return OLD;
        end if;
        return NEW;
    end if;

    if TG_OP <> 'INSERT' then
        previous_row := to_jsonb(OLD);
    end if;
    if TG_OP <> 'DELETE' then
        current_row := to_jsonb(NEW);
    end if;

    if TG_OP = 'UPDATE' and previous_row = current_row then
        return NEW;
    end if;

    target_project_id := coalesce(
        current_row ->> 'project_id',
        previous_row ->> 'project_id',
        current_row ->> 'id',
        previous_row ->> 'id'
    )::bigint;
    if target_project_id is null then
        if TG_OP = 'DELETE' then
            return OLD;
        end if;
        return NEW;
    end if;

    select project.project_name, project.owner_user_id
    into project_name_snapshot, project_owner_id
    from public.projects as project
    where project.project_id = target_project_id;
    project_exists := found;

    if project_exists then
        project_deleted_at := null;
    elsif TG_OP = 'DELETE' then
        select audit.project_name_snapshot, audit.project_owner_id, audit.project_deleted_at
        into project_name_snapshot, project_owner_id, project_deleted_at
        from public.audit_logs as audit
        where audit.project_id = target_project_id
        order by audit.project_deleted_at desc nulls last, audit.created_at desc
        limit 1;
        snapshot_found := found;
    end if;

    if not project_exists and not (
        TG_OP = 'DELETE'
        and (TG_TABLE_NAME = 'projects' or snapshot_found)
    ) then
        if TG_OP = 'DELETE' then
            return OLD;
        end if;
        return NEW;
    end if;

    if TG_TABLE_NAME = 'projects' and TG_OP = 'DELETE' then
        project_name_snapshot := coalesce(
            nullif(to_jsonb(OLD) ->> 'project_name', ''),
            project_name_snapshot
        );
        project_owner_id := coalesce(
            nullif(to_jsonb(OLD) ->> 'owner_user_id', '')::uuid,
            project_owner_id
        );
        project_deleted_at := now();
    elsif not project_exists then
        project_deleted_at := coalesce(project_deleted_at, now());
    end if;

    select coalesce(
        nullif(profile.full_name, ''),
        nullif(auth.jwt() ->> 'email', ''),
        actor_id::text
    )
    into actor_name
    from (select 1) as singleton
    left join public.profiles as profile on profile.user_id = actor_id;

    entry_name := coalesce(
        nullif(coalesce(current_row, previous_row) ->> 'project_name', ''),
        nullif(coalesce(current_row, previous_row) ->> 'task_name', ''),
        nullif(coalesce(current_row, previous_row) ->> 'issue_title', ''),
        nullif(coalesce(current_row, previous_row) ->> 'milestone_name', ''),
        nullif(coalesce(current_row, previous_row) ->> 'report_title', ''),
        nullif(coalesce(current_row, previous_row) ->> 'title', ''),
        nullif(coalesce(current_row, previous_row) ->> 'name', ''),
        'Project data'
    );

    if TG_OP = 'INSERT' then
        entry_action := 'Created';
    elsif TG_OP = 'DELETE' then
        entry_action := 'Deleted';
    else
        entry_action := 'Updated';
        select array_agg(changed.key order by changed.key)
        into changed_fields
        from jsonb_each(current_row) as changed(key, value)
        where previous_row -> changed.key is distinct from changed.value;

        if cardinality(changed_fields) = 1 and changed_fields[1] = 'status' then
            entry_action := 'Status Changed';
            entry_meta := jsonb_build_object(
                'field', 'status',
                'from', previous_row ->> 'status',
                'to', current_row ->> 'status'
            );
        else
            entry_meta := jsonb_build_object('fields', to_jsonb(changed_fields));
        end if;
    end if;

    entity_name := case TG_TABLE_NAME
        when 'projects' then 'Project'
        when 'team_members' then 'Team Member'
        when 'tasks' then 'Task'
        when 'diary_logs' then 'Diary Entry'
        when 'milestones' then 'Milestone'
        when 'issues' then 'Issue'
        when 'weekly_reports' then 'Weekly Report'
        when 'project_reports' then 'Project Report'
        when 'task_comments' then 'Task Comment'
        when 'project_shares' then 'Project Access'
        else TG_TABLE_NAME
    end;

    insert into public.audit_logs (
        project_id, project_name_snapshot, project_owner_id, project_deleted_at,
        user_id, user_name, action, entity, name, meta
    ) values (
        target_project_id, project_name_snapshot, project_owner_id, project_deleted_at,
        actor_id, actor_name, entry_action, entity_name, entry_name, entry_meta
    );

    if TG_OP = 'DELETE' then
        return OLD;
    end if;
    return NEW;
end;
$$;

revoke all on function public.capture_project_audit_log() from public;

do $$
declare
    table_name text;
begin
    foreach table_name in array array[
        'projects', 'team_members', 'tasks', 'diary_logs', 'milestones',
        'issues', 'weekly_reports', 'project_reports', 'task_comments',
        'project_shares'
    ] loop
        execute format('drop trigger if exists capture_project_audit_log on public.%I', table_name);
        execute format('drop trigger if exists capture_project_audit_log_before_delete on public.%I', table_name);
        if table_name = 'projects' then
            execute 'create trigger capture_project_audit_log after insert or update on public.projects for each row execute function public.capture_project_audit_log()';
            execute 'create trigger capture_project_audit_log_before_delete before delete on public.projects for each row execute function public.capture_project_audit_log()';
        else
            execute format(
                'create trigger capture_project_audit_log after insert or update or delete on public.%I for each row execute function public.capture_project_audit_log()',
                table_name
            );
        end if;
    end loop;
end
$$;

notify pgrst, 'reload schema';
