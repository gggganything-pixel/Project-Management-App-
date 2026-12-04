alter table public.tasks
    add column if not exists created_by_auth_id uuid references auth.users(id) on delete set null,
    add column if not exists updated_by_auth_id uuid references auth.users(id) on delete set null;

alter table public.issues
    add column if not exists reported_by_auth_id uuid references auth.users(id) on delete set null,
    add column if not exists updated_by_auth_id uuid references auth.users(id) on delete set null;

alter table public.weekly_reports
    add column if not exists submitted_by_auth_id uuid references auth.users(id) on delete set null,
    add column if not exists updated_by_auth_id uuid references auth.users(id) on delete set null;

alter table public.diary_logs
    add column if not exists user_auth_id uuid references auth.users(id) on delete set null,
    add column if not exists updated_by_auth_id uuid references auth.users(id) on delete set null;

create or replace function public.set_record_authorship()
returns trigger
language plpgsql
set search_path = public, pg_temp
as $$
declare
    actor_id uuid := auth.uid();
begin
    if actor_id is null then
        return new;
    end if;

    if TG_TABLE_NAME = 'tasks' then
        if TG_OP = 'INSERT' then
            new := jsonb_populate_record(
                new,
                jsonb_build_object('created_by_auth_id', actor_id)
            );
        end if;
        new := jsonb_populate_record(
            new,
            jsonb_build_object('updated_by_auth_id', actor_id)
        );
    elsif TG_TABLE_NAME = 'issues' then
        if TG_OP = 'INSERT' then
            new := jsonb_populate_record(
                new,
                jsonb_build_object('reported_by_auth_id', actor_id)
            );
        end if;
        new := jsonb_populate_record(
            new,
            jsonb_build_object('updated_by_auth_id', actor_id)
        );
    elsif TG_TABLE_NAME = 'weekly_reports' then
        if TG_OP = 'INSERT' then
            new := jsonb_populate_record(
                new,
                jsonb_build_object('submitted_by_auth_id', actor_id)
            );
        end if;
        new := jsonb_populate_record(
            new,
            jsonb_build_object('updated_by_auth_id', actor_id)
        );
    elsif TG_TABLE_NAME = 'diary_logs' then
        if TG_OP = 'INSERT' then
            new := jsonb_populate_record(
                new,
                jsonb_build_object('user_auth_id', actor_id)
            );
        end if;
        new := jsonb_populate_record(
            new,
            jsonb_build_object('updated_by_auth_id', actor_id)
        );
    end if;

    return new;
end;
$$;

revoke all on function public.set_record_authorship() from public;

drop trigger if exists set_record_authorship on public.tasks;
create trigger set_record_authorship
    before insert or update on public.tasks
    for each row execute function public.set_record_authorship();

drop trigger if exists set_record_authorship on public.issues;
create trigger set_record_authorship
    before insert or update on public.issues
    for each row execute function public.set_record_authorship();

drop trigger if exists set_record_authorship on public.weekly_reports;
create trigger set_record_authorship
    before insert or update on public.weekly_reports
    for each row execute function public.set_record_authorship();

drop trigger if exists set_record_authorship on public.diary_logs;
create trigger set_record_authorship
    before insert or update on public.diary_logs
    for each row execute function public.set_record_authorship();

notify pgrst, 'reload schema';
