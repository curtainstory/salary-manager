-- Salary Manager: single-owner cloud storage
-- Run this in Supabase SQL Editor for the free project.
-- The authenticated owner can read/write only their own workspace row.

create table if not exists public.salary_manager_data (
  owner_id uuid primary key references auth.users(id) on delete cascade,
  payload jsonb not null default '{"version":1,"employees":[],"payments":[]}'::jsonb,
  revision bigint not null default 1,
  updated_at timestamptz not null default now(),
  constraint salary_manager_payload_is_object check (jsonb_typeof(payload) = 'object')
);

alter table public.salary_manager_data enable row level security;

drop policy if exists "Owner reads own salary data" on public.salary_manager_data;
create policy "Owner reads own salary data"
  on public.salary_manager_data for select
  to authenticated
  using (auth.uid() = owner_id);

drop policy if exists "Owner inserts own salary data" on public.salary_manager_data;
create policy "Owner inserts own salary data"
  on public.salary_manager_data for insert
  to authenticated
  with check (auth.uid() = owner_id);

drop policy if exists "Owner updates own salary data" on public.salary_manager_data;
create policy "Owner updates own salary data"
  on public.salary_manager_data for update
  to authenticated
  using (auth.uid() = owner_id)
  with check (auth.uid() = owner_id);

-- Atomic compare-and-swap: prevents an older/offline device from silently
-- overwriting a newer cloud revision. A conflict must be downloaded/merged.
create or replace function public.save_salary_manager_data(
  p_payload jsonb,
  p_expected_revision bigint
)
returns table (saved_revision bigint, saved_at timestamptz)
language plpgsql
security invoker
set search_path = public
as $$
declare
  v_owner uuid := auth.uid();
  v_revision bigint;
  v_updated_at timestamptz;
begin
  if v_owner is null then
    raise exception 'Authentication required';
  end if;

  if jsonb_typeof(p_payload) <> 'object' then
    raise exception 'Invalid salary data payload';
  end if;

  insert into public.salary_manager_data(owner_id, payload, revision, updated_at)
  values (v_owner, p_payload, 0, now())
  on conflict (owner_id) do nothing;

  select revision into v_revision
  from public.salary_manager_data
  where owner_id = v_owner
  for update;

  if v_revision <> p_expected_revision then
    raise exception 'SALARY_DATA_CONFLICT:%', v_revision using errcode = '40001';
  end if;

  update public.salary_manager_data
  set payload = p_payload,
      revision = revision + 1,
      updated_at = now()
  where owner_id = v_owner
  returning revision, updated_at into v_revision, v_updated_at;

  return query select v_revision, v_updated_at;
end;
$$;

revoke all on function public.save_salary_manager_data(jsonb, bigint) from public;
grant execute on function public.save_salary_manager_data(jsonb, bigint) to authenticated;

-- No public/anonymous access.
revoke all on public.salary_manager_data from anon;
grant select, insert, update on public.salary_manager_data to authenticated;
