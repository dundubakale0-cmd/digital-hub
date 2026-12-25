-- DIGITAL HUB free pilot schema.
-- Run once in the Supabase SQL editor. Keep the project in pilot status until
-- paid backups, recovery, monitoring, and the production payment workflow exist.

create extension if not exists pgcrypto;

create sequence if not exists public.customer_account_seq start with 1000000001;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete restrict,
  account_no text not null unique,
  display_name text not null,
  role text not null default 'customer' check (role in ('customer', 'manager')),
  status text not null default 'active' check (status in ('active', 'closed')),
  created_at timestamptz not null default now(),
  closed_at timestamptz
);

create table if not exists public.ledger_entries (
  id uuid primary key default gen_random_uuid(),
  customer_id uuid not null references public.profiles(id) on delete restrict,
  amount numeric(14,2) not null check (amount <> 0),
  entry_type text not null check (entry_type in ('transfer_in', 'transfer_out', 'deposit', 'withdrawal', 'manager_adjustment')),
  reference_id uuid,
  reason text not null,
  actor_id uuid references public.profiles(id) on delete restrict,
  created_at timestamptz not null default now()
);

create table if not exists public.deposit_requests (
  id uuid primary key default gen_random_uuid(),
  customer_id uuid not null references public.profiles(id) on delete restrict,
  amount numeric(14,2) not null check (amount > 0 and amount <= 50000),
  utr text not null check (length(trim(utr)) between 6 and 80),
  proof_path text,
  status text not null default 'pending' check (status in ('pending', 'approved', 'rejected')),
  review_reason text,
  reviewed_by uuid references public.profiles(id) on delete restrict,
  created_at timestamptz not null default now(),
  reviewed_at timestamptz
);
create unique index if not exists deposit_requests_utr_unique on public.deposit_requests (lower(trim(utr)));

create table if not exists public.withdrawal_requests (
  id uuid primary key default gen_random_uuid(),
  customer_id uuid not null references public.profiles(id) on delete restrict,
  amount numeric(14,2) not null check (amount > 0 and amount <= 50000),
  note text,
  status text not null default 'pending' check (status in ('pending', 'approved', 'rejected')),
  review_reason text,
  reviewed_by uuid references public.profiles(id) on delete restrict,
  created_at timestamptz not null default now(),
  reviewed_at timestamptz
);

create table if not exists public.audit_events (
  id bigint generated always as identity primary key,
  actor_id uuid not null references public.profiles(id) on delete restrict,
  action text not null,
  subject_type text not null,
  subject_id text not null,
  reason text not null,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

create index if not exists ledger_customer_date_idx on public.ledger_entries (customer_id, created_at desc);
create index if not exists deposits_customer_date_idx on public.deposit_requests (customer_id, created_at desc);
create index if not exists withdrawals_customer_date_idx on public.withdrawal_requests (customer_id, created_at desc);
create index if not exists audit_date_idx on public.audit_events (created_at desc);

create or replace function public.create_customer_profile()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id, account_no, display_name)
  values (
    new.id,
    'DH' || lpad(nextval('public.customer_account_seq')::text, 10, '0'),
    coalesce(nullif(trim(new.raw_user_meta_data ->> 'display_name'), ''), 'Customer')
  );
  return new;
end;
$$;

drop trigger if exists on_auth_user_created_dh_profile on auth.users;
create trigger on_auth_user_created_dh_profile
after insert on auth.users
for each row execute function public.create_customer_profile();

create or replace function public.is_manager()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.profiles p
    where p.id = (select auth.uid()) and p.role = 'manager' and p.status = 'active'
  );
$$;

create or replace function public.is_active_customer()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.profiles p
    where p.id = (select auth.uid()) and p.role = 'customer' and p.status = 'active'
  );
$$;

alter table public.profiles enable row level security;
alter table public.ledger_entries enable row level security;
alter table public.deposit_requests enable row level security;
alter table public.withdrawal_requests enable row level security;
alter table public.audit_events enable row level security;

drop policy if exists profiles_select_owner_or_manager on public.profiles;
create policy profiles_select_owner_or_manager on public.profiles
for select to authenticated
using (id = (select auth.uid()) or (select public.is_manager()));

drop policy if exists profiles_update_own_name on public.profiles;
create policy profiles_update_own_name on public.profiles
for update to authenticated
using (id = (select auth.uid()) and status = 'active' and role = 'customer')
with check (id = (select auth.uid()) and status = 'active' and role = 'customer');

drop policy if exists ledger_select_owner_or_manager on public.ledger_entries;
create policy ledger_select_owner_or_manager on public.ledger_entries
for select to authenticated
using ((customer_id = (select auth.uid()) and (select public.is_active_customer())) or (select public.is_manager()));

drop policy if exists deposits_select_owner_or_manager on public.deposit_requests;
create policy deposits_select_owner_or_manager on public.deposit_requests
for select to authenticated
using ((customer_id = (select auth.uid()) and (select public.is_active_customer())) or (select public.is_manager()));

drop policy if exists deposits_insert_own_pending on public.deposit_requests;
create policy deposits_insert_own_pending on public.deposit_requests
for insert to authenticated
with check (
  customer_id = (select auth.uid()) and (select public.is_active_customer())
  and status = 'pending' and reviewed_by is null and reviewed_at is null
);

drop policy if exists withdrawals_select_owner_or_manager on public.withdrawal_requests;
create policy withdrawals_select_owner_or_manager on public.withdrawal_requests
for select to authenticated
using ((customer_id = (select auth.uid()) and (select public.is_active_customer())) or (select public.is_manager()));

drop policy if exists withdrawals_insert_own_pending on public.withdrawal_requests;
create policy withdrawals_insert_own_pending on public.withdrawal_requests
for insert to authenticated
with check (
  customer_id = (select auth.uid()) and (select public.is_active_customer())
  and status = 'pending' and reviewed_by is null and reviewed_at is null
);

drop policy if exists audit_select_manager on public.audit_events;
create policy audit_select_manager on public.audit_events
for select to authenticated
using ((select public.is_manager()));

revoke all on public.profiles, public.ledger_entries, public.deposit_requests, public.withdrawal_requests, public.audit_events from anon, authenticated;
grant select on public.profiles, public.ledger_entries, public.deposit_requests, public.withdrawal_requests, public.audit_events to authenticated;
grant update (display_name) on public.profiles to authenticated;
grant insert (customer_id, amount, utr, proof_path) on public.deposit_requests to authenticated;
grant insert (customer_id, amount, note) on public.withdrawal_requests to authenticated;
revoke all on function public.create_customer_profile() from public, anon, authenticated;
grant execute on function public.is_manager() to authenticated;
grant execute on function public.is_active_customer() to authenticated;

create or replace view public.customer_balances
with (security_invoker = true)
as
select p.id as customer_id,
       p.account_no,
       p.display_name,
       p.status,
       coalesce(sum(l.amount), 0)::numeric(14,2) as balance
from public.profiles p
left join public.ledger_entries l on l.customer_id = p.id
group by p.id, p.account_no, p.display_name, p.status;
grant select on public.customer_balances to authenticated;

create or replace function public.transfer_to_customer(p_account_no text, p_amount numeric, p_note text default 'Customer transfer')
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_sender uuid := (select auth.uid());
  v_recipient uuid;
  v_ref uuid := gen_random_uuid();
  v_balance numeric(14,2);
begin
  if v_sender is null or not (select public.is_active_customer()) then raise exception 'Active customer sign-in required'; end if;
  if p_amount is null or p_amount <= 0 or p_amount > 50000 then raise exception 'Enter a valid transfer amount'; end if;
  select p.id into v_recipient from public.profiles p where p.account_no = upper(trim(p_account_no)) and p.status = 'active' and p.role = 'customer';
  if v_recipient is null or v_recipient = v_sender then raise exception 'Recipient account is not valid'; end if;
  perform 1 from public.profiles p where p.id in (v_sender, v_recipient) order by p.id for update;
  select coalesce(sum(l.amount), 0) into v_balance from public.ledger_entries l where l.customer_id = v_sender;
  if v_balance < p_amount then raise exception 'Insufficient available balance'; end if;
  insert into public.ledger_entries (customer_id, amount, entry_type, reference_id, reason, actor_id)
  values (v_sender, -p_amount, 'transfer_out', v_ref, left(coalesce(nullif(trim(p_note), ''), 'Customer transfer'), 180), v_sender),
         (v_recipient, p_amount, 'transfer_in', v_ref, left(coalesce(nullif(trim(p_note), ''), 'Customer transfer'), 180), v_sender);
  insert into public.audit_events (actor_id, action, subject_type, subject_id, reason, details)
  values (v_sender, 'transfer', 'transfer', v_ref::text, 'Customer initiated transfer', jsonb_build_object('recipient', v_recipient, 'amount', p_amount));
  return v_ref;
end;
$$;

create or replace function public.review_deposit(p_request_id uuid, p_approve boolean, p_reason text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  r public.deposit_requests%rowtype;
  v_manager uuid := (select auth.uid());
begin
  if not (select public.is_manager()) then raise exception 'Manager access required'; end if;
  if length(trim(coalesce(p_reason, ''))) < 3 then raise exception 'Enter a review reason'; end if;
  select * into r from public.deposit_requests where id = p_request_id for update;
  if not found or r.status <> 'pending' then raise exception 'Deposit request is not pending'; end if;
  if p_approve then
    perform 1 from public.profiles where id = r.customer_id and status = 'active' for update;
    if not found then raise exception 'Customer account is closed'; end if;
    insert into public.ledger_entries (customer_id, amount, entry_type, reference_id, reason, actor_id)
    values (r.customer_id, r.amount, 'deposit', r.id, 'Approved Slice deposit request', v_manager);
  end if;
  update public.deposit_requests
  set status = case when p_approve then 'approved' else 'rejected' end,
      review_reason = left(trim(p_reason), 500), reviewed_by = v_manager, reviewed_at = now()
  where id = r.id;
  insert into public.audit_events (actor_id, action, subject_type, subject_id, reason, details)
  values (v_manager, case when p_approve then 'approve_deposit' else 'reject_deposit' end,
          'deposit_request', r.id::text, left(trim(p_reason), 500), jsonb_build_object('customer_id', r.customer_id, 'amount', r.amount));
end;
$$;

create or replace function public.review_withdrawal(p_request_id uuid, p_approve boolean, p_reason text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  r public.withdrawal_requests%rowtype;
  v_manager uuid := (select auth.uid());
  v_balance numeric(14,2);
begin
  if not (select public.is_manager()) then raise exception 'Manager access required'; end if;
  if length(trim(coalesce(p_reason, ''))) < 3 then raise exception 'Enter a review reason'; end if;
  select * into r from public.withdrawal_requests where id = p_request_id for update;
  if not found or r.status <> 'pending' then raise exception 'Withdrawal request is not pending'; end if;
  if p_approve then
    perform 1 from public.profiles where id = r.customer_id and status = 'active' for update;
    if not found then raise exception 'Customer account is closed'; end if;
    select coalesce(sum(l.amount), 0) into v_balance from public.ledger_entries l where l.customer_id = r.customer_id;
    if v_balance < r.amount then raise exception 'Customer has insufficient available balance'; end if;
    insert into public.ledger_entries (customer_id, amount, entry_type, reference_id, reason, actor_id)
    values (r.customer_id, -r.amount, 'withdrawal', r.id, 'Approved withdrawal request', v_manager);
  end if;
  update public.withdrawal_requests
  set status = case when p_approve then 'approved' else 'rejected' end,
      review_reason = left(trim(p_reason), 500), reviewed_by = v_manager, reviewed_at = now()
  where id = r.id;
  insert into public.audit_events (actor_id, action, subject_type, subject_id, reason, details)
  values (v_manager, case when p_approve then 'approve_withdrawal' else 'reject_withdrawal' end,
          'withdrawal_request', r.id::text, left(trim(p_reason), 500), jsonb_build_object('customer_id', r.customer_id, 'amount', r.amount));
end;
$$;

create or replace function public.manager_adjust_balance(p_customer_id uuid, p_delta numeric, p_reason text)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_manager uuid := (select auth.uid());
  v_balance numeric(14,2);
  v_ref uuid := gen_random_uuid();
begin
  if not (select public.is_manager()) then raise exception 'Manager access required'; end if;
  if p_delta is null or p_delta = 0 or abs(p_delta) > 50000 then raise exception 'Enter a valid balance adjustment'; end if;
  if length(trim(coalesce(p_reason, ''))) < 3 then raise exception 'Enter an adjustment reason'; end if;
  perform 1 from public.profiles p where p.id = p_customer_id and p.role = 'customer' and p.status = 'active' for update;
  if not found then raise exception 'Active customer account not found'; end if;
  select coalesce(sum(l.amount), 0) into v_balance from public.ledger_entries l where l.customer_id = p_customer_id;
  if v_balance + p_delta < 0 then raise exception 'Adjustment cannot make the balance negative'; end if;
  insert into public.ledger_entries (customer_id, amount, entry_type, reference_id, reason, actor_id)
  values (p_customer_id, p_delta, 'manager_adjustment', v_ref, left(trim(p_reason), 500), v_manager);
  insert into public.audit_events (actor_id, action, subject_type, subject_id, reason, details)
  values (v_manager, 'balance_adjustment', 'customer', p_customer_id::text, left(trim(p_reason), 500), jsonb_build_object('delta', p_delta, 'balance_before', v_balance, 'balance_after', v_balance + p_delta));
  return v_ref;
end;
$$;

create or replace function public.close_customer_account(p_customer_id uuid, p_reason text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_manager uuid := (select auth.uid());
begin
  if not (select public.is_manager()) then raise exception 'Manager access required'; end if;
  if length(trim(coalesce(p_reason, ''))) < 3 then raise exception 'Enter a closure reason'; end if;
  update public.profiles set status = 'closed', closed_at = now()
  where id = p_customer_id and role = 'customer' and status = 'active';
  if not found then raise exception 'Active customer account not found'; end if;
  insert into public.audit_events (actor_id, action, subject_type, subject_id, reason)
  values (v_manager, 'close_account', 'customer', p_customer_id::text, left(trim(p_reason), 500));
end;
$$;

revoke all on function public.transfer_to_customer(text, numeric, text) from public, anon;
revoke all on function public.review_deposit(uuid, boolean, text) from public, anon;
revoke all on function public.review_withdrawal(uuid, boolean, text) from public, anon;
revoke all on function public.manager_adjust_balance(uuid, numeric, text) from public, anon;
revoke all on function public.close_customer_account(uuid, text) from public, anon;
grant execute on function public.transfer_to_customer(text, numeric, text) to authenticated;
grant execute on function public.review_deposit(uuid, boolean, text) to authenticated;
grant execute on function public.review_withdrawal(uuid, boolean, text) to authenticated;
grant execute on function public.manager_adjust_balance(uuid, numeric, text) to authenticated;
grant execute on function public.close_customer_account(uuid, text) to authenticated;

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('deposit-proofs', 'deposit-proofs', false, 5242880, array['image/jpeg', 'image/png', 'image/webp'])
on conflict (id) do update set public = false, file_size_limit = 5242880,
  allowed_mime_types = array['image/jpeg', 'image/png', 'image/webp'];

drop policy if exists deposit_proofs_customer_upload_own on storage.objects;
create policy deposit_proofs_customer_upload_own on storage.objects
for insert to authenticated
with check (bucket_id = 'deposit-proofs' and (storage.foldername(name))[1] = (select auth.uid()::text) and (select public.is_active_customer()));

drop policy if exists deposit_proofs_customer_read_own on storage.objects;
create policy deposit_proofs_customer_read_own on storage.objects
for select to authenticated
using (bucket_id = 'deposit-proofs' and (storage.foldername(name))[1] = (select auth.uid()::text) and (select public.is_active_customer()));

drop policy if exists deposit_proofs_manager_read on storage.objects;
create policy deposit_proofs_manager_read on storage.objects
for select to authenticated
using (bucket_id = 'deposit-proofs' and (select public.is_manager()));

-- No direct client writes to ledger or audit tables. Requests and balance changes
-- are recorded through constrained policies and manager RPCs above. Account closure
-- is soft closure so the financial history remains auditable.
