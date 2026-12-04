alter table public.projects
    add column if not exists owner_user_id uuid references auth.users(id) on delete cascade;

-- Remove ownership values inferred from roster membership by earlier migration versions.
update public.projects as project
set owner_user_id = null
where exists (
    select 1
    from public.team_members as team_member
    where team_member.project_id = project.project_id
        and team_member.user_id = project.owner_user_id
);

with project_owner_candidates as (
    select
        project.project_id,
        profile.user_id
    from public.projects as project
    join public.users as legacy_user
        on legacy_user.user_id = project.project_manager_id
    join public.profiles as profile
        on lower(btrim(profile.email)) = lower(btrim(legacy_user.email))
    where nullif(btrim(legacy_user.email), '') is not null
        and profile.user_id is not null
),
unambiguous_project_owners as (
    select
        project_id,
        min(user_id::text)::uuid as owner_user_id
    from project_owner_candidates
    group by project_id
    having count(distinct user_id) = 1
)
update public.projects as project
set owner_user_id = unambiguous_project_owners.owner_user_id
from unambiguous_project_owners
where project.project_id = unambiguous_project_owners.project_id
    and project.owner_user_id is null;

do $$
declare
    unowned_count bigint;
begin
    select count(*)
    into unowned_count
    from public.projects
    where owner_user_id is null;

    raise notice 'Projects still requiring an explicit owner mapping: %', unowned_count;
end
$$;

notify pgrst, 'reload schema';
