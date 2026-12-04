-- ============================================================
-- Add contract-schedule columns to public.payments
-- PROJECT CHECK: run this in Supabase SQL Editor of project
--   umdccvvyjyuepmzmqqfn  (https://umdccvvyjyuepmzmqqfn.supabase.co)
-- NOT "jugulbadigul-eng's Project".
-- ============================================================

-- Project check: the Supabase URL of the correct project ends in
--   umdccvvyjyuepmzmqqfn  — confirm in the project's Settings > API before running.

-- Step 1: add the four new columns (safe to re-run)
alter table public.payments add column if not exists schedule_ref         text;
alter table public.payments add column if not exists timeline_months      text;
alter table public.payments add column if not exists timeline_start       date;
alter table public.payments add column if not exists timeline_end         date;
alter table public.payments add column if not exists percent_value        numeric(6, 1);
alter table public.payments add column if not exists payment_conditions   text;

-- Step 2: verify
select column_name, data_type
from information_schema.columns
where table_schema = 'public'
  and table_name = 'payments'
order by ordinal_position;

-- Expected to include: schedule_ref (text), timeline_months (text),
-- timeline_start (date), timeline_end (date),
-- percent_value (numeric), payment_conditions (text)
