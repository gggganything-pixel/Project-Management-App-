drop function if exists public.resolve_login_email(text);

create function public.resolve_login_email(target_full_name text)
returns text
language sql
stable
security definer
set search_path = public
as $function$
    select case
        when count(distinct lower(btrim(profile.email))) = 1
            then min(btrim(profile.email))
        else null
    end
    from public.profiles as profile
    where lower(btrim(profile.full_name)) = lower(btrim(target_full_name))
        and nullif(btrim(profile.full_name), '') is not null
        and nullif(btrim(profile.email), '') is not null;
$function$;

revoke all on function public.resolve_login_email(text) from public;
grant execute on function public.resolve_login_email(text) to anon, authenticated;

notify pgrst, 'reload schema';
