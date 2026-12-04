alter table public.projects
    add column if not exists project_manager_auth_id uuid
        references auth.users(id) on delete set null;

do $$
begin
    if to_regclass('public.users') is not null then
        execute $backfill$
            with manager_candidates as (
                select
                    legacy_user.user_id as legacy_manager_id,
                    min(profile.user_id::text)::uuid as manager_auth_id
                from public.users as legacy_user
                join public.profiles as profile
                    on lower(btrim(profile.email)) = lower(btrim(legacy_user.email))
                where nullif(btrim(legacy_user.email), '') is not null
                    and profile.user_id is not null
                group by legacy_user.user_id
                having count(distinct profile.user_id) = 1
            )
            update public.projects as project
            set project_manager_auth_id = manager_candidates.manager_auth_id
            from manager_candidates
            where manager_candidates.legacy_manager_id = project.project_manager_id
                and project.project_manager_auth_id is null
                and project.project_manager_id is not null
        $backfill$;
    else
        raise notice 'Skipping project manager backfill: public.users does not exist. Manager UUIDs can be selected in Project Details.';
    end if;
end
$$;

grant update (project_manager_auth_id) on public.projects to authenticated;

notify pgrst, 'reload schema';
