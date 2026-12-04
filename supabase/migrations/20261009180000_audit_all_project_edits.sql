alter table public.audit_logs enable row level security;
grant select, delete on public.audit_logs to authenticated;
revoke insert, update on public.audit_logs from authenticated;

alter table public.project_reports enable row level security;
grant select, insert, update, delete on public.project_reports to authenticated;

do $$
declare
    policy_row record;
begin
    for policy_row in
        select policyname
        from pg_policies
        where schemaname = 'public' and tablename = 'project_reports'
    loop
        execute format('drop policy %I on public.project_reports', policy_row.policyname);
    end loop;

    for policy_row in
        select policyname
        from pg_policies
        where schemaname = 'public' and tablename = 'audit_logs'
    loop
        execute format('drop policy %I on public.audit_logs', policy_row.policyname);
    end loop;
end
$$;

create policy "Authenticated users can manage accessible project reports"
    on public.project_reports for all to authenticated
    using (public.user_can_access_project(project_id::bigint))
    with check (public.user_can_access_project(project_id::bigint));

create policy "Authenticated users can view project audit logs"
    on public.audit_logs for select to authenticated
    using (public.user_can_access_project(project_id::bigint));

create policy "Project owners can clear audit logs"
    on public.audit_logs for delete to authenticated
    using (public.is_project_owner(project_id::bigint));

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

    if not exists (
        select 1 from public.projects where project_id = target_project_id
    ) then
        if TG_OP = 'DELETE' then
            return OLD;
        end if;
        return NEW;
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
        project_id, user_id, user_name, action, entity, name, meta
    ) values (
        target_project_id, actor_id, actor_name, entry_action,
        entity_name, entry_name, entry_meta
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
        execute format(
            'create trigger capture_project_audit_log after insert or update or delete on public.%I for each row execute function public.capture_project_audit_log()',
            table_name
        );
    end loop;
end
$$;

notify pgrst, 'reload schema';
