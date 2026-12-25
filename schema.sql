-- DIGITAL HUB free pilot database foundation
-- Run in Supabase SQL Editor as project owner.
-- No real-money payment processing is provided.

create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete restrict,
  full_name text not null default '',
  role text not null default 'customer' check (role in ('customer','manager')),
  created_at timestamptz not null default now()
);

create table if not exists public.accounts (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null unique references public.profiles(id) on delete restrict,
  account_number text not null unique,
  status text not null default 'active' check (status in ('active','closed','suspended')),
  created_at timestamptz not null default now()
);

create table if not exists public.ledger_entries (
  id uuid primary key default gen_random_uuid(),
  account_id uuid not null references public.accounts(id) on delete restrict,
  amount numeric(14,2) not null check (amount <> 0),
  entry_type text not null check (entry_type in ('deposit','withdrawal','transfer_in','transfer_out','manager_credit','manager_debit')),
  description text not null,
  reference_id uuid,
  created_by uuid references public.profiles(id) on delete restrict,
  created_at timestamptz not null default now()
);

create table if not exists public.money_requests (
  id uuid primary key default gen_random_uuid(),
  account_id uuid not null references public.accounts(id) on delete restrict,
  request_type text not null check (request_type in ('deposit','withdrawal')),
  amount numeric(14,2) not null check (amount > 0),
  payment_utr text,
  screenshot_path text,
  customer_note text,
  status text not null default 'pending' check (status in ('pending','approved','rejected')),
  reviewed_by uuid references public.profiles(id) on delete restrict,
  reviewed_at timestamptz,
  created_at timestamptz not null default now()
);

create table if not exists public.audit_log (
  id uuid primary key default gen_random_uuid(),
  actor_id uuid references public.profiles(id) on delete restrict,
  action text not null,
  target_account_id uuid references public.accounts(id) on delete restrict,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

create index if not exists ledger_account_created_idx on public.ledger_entries(account_id, created_at desc);
create index if not exists requests_account_created_idx on public.money_requests(account_id, created_at desc);
create index if not exists requests_status_idx on public.money_requests(status, created_at);

create or replace function public.is_manager()
returns boolean language sql stable security definer set search_path = public
as $$ select exists(select 1 from public.profiles p where p.id = auth.uid() and p.role = 'manager') $$;

create or replace function public.create_profile_and_account()
returns trigger language plpgsql security definer set search_path = public
as $$
declare v_name text; v_number text;
begin
  v_name := coalesce(new.raw_user_meta_data->>'full_name', 'Customer');
  insert into public.profiles(id, full_name) values(new.id, v_name) on conflict (id) do nothing;
  v_number := 'DH' || upper(substr(replace(new.id::text,'-',''),1,10));
  insert into public.accounts(user_id, account_number) values(new.id, v_number) on conflict (user_id) do nothing;
  return new;
end; $$;

drop trigger if exists on_auth_user_created_dh on auth.users;
create trigger on_auth_user_created_dh after insert on auth.users for each row execute procedure public.create_profile_and_account();

alter table public.profiles enable row level security;
alter table public.accounts enable row level security;
alter table public.ledger_entries enable row level security;
alter table public.money_requests enable row level security;
alter table public.audit_log enable row level security;

revoke all on public.profiles, public.accounts, public.ledger_entries, public.money_requests, public.audit_log from anon;
grant select on public.profiles, public.accounts, public.ledger_entries, public.money_requests to authenticated;
grant insert on public.money_requests to authenticated;
grant select on public.audit_log to authenticated;

drop policy if exists profile_self_or_manager on public.profiles;
create policy profile_self_or_manager on public.profiles for select to authenticated using (id = auth.uid() or public.is_manager());
drop policy if exists account_self_or_manager on public.accounts;
create policy account_self_or_manager on public.accounts for select to authenticated using (user_id = auth.uid() or public.is_manager());
drop policy if exists ledger_self_or_manager on public.ledger_entries;
create policy ledger_self_or_manager on public.ledger_entries for select to authenticated using (exists(select 1 from public.accounts a where a.id = account_id and (a.user_id = auth.uid() or public.is_manager())));
drop policy if exists requests_self_or_manager on public.money_requests;
create policy requests_self_or_manager on public.money_requests for select to authenticated using (exists(select 1 from public.accounts a where a.id = account_id and (a.user_id = auth.uid() or public.is_manager())));
drop policy if exists request_insert_own_account on public.money_requests;
create policy request_insert_own_account on public.money_requests for insert to authenticated with check (status = 'pending' and reviewed_by is null and exists(select 1 from public.accounts a where a.id = account_id and a.user_id = auth.uid() and a.status = 'active'));
drop policy if exists audit_manager_read on public.audit_log;
create policy audit_manager_read on public.audit_log for select to authenticated using (public.is_manager());

-- Never allow browser clients to edit ledger, balances, request status, account status, or audit rows.
revoke insert, update, delete, truncate on public.ledger_entries, public.audit_log, public.accounts from anon, authenticated;
revoke update, delete on public.money_requests from anon, authenticated;
revoke insert, update, delete on public.profiles from anon, authenticated;

create or replace function public.manager_review_request(p_request_id uuid, p_approve boolean)
returns void language plpgsql security definer set search_path = public
as $$
declare r public.money_requests%rowtype; a public.accounts%rowtype; v_balance numeric(14,2);
begin
  if not public.is_manager() then raise exception 'Manager permission required'; end if;
  select * into r from public.money_requests where id = p_request_id for update;
  if not found or r.status <> 'pending' then raise exception 'Request not found or already reviewed'; end if;
  select * into a from public.accounts where id = r.account_id for update;
  if not found or a.status <> 'active' then raise exception 'Account is not active'; end if;
  select coalesce(sum(amount),0) into v_balance from public.ledger_entries where account_id = r.account_id;
  if p_approve and r.request_type = 'withdrawal' and v_balance < r.amount then raise exception 'Insufficient ledger balance'; end if;
  update public.money_requests set status = case when p_approve then 'approved' else 'rejected' end, reviewed_by = auth.uid(), reviewed_at = now() where id = r.id;
  if p_approve then
    insert into public.ledger_entries(account_id, amount, entry_type, description, reference_id, created_by)
    values(r.account_id, case when r.request_type = 'deposit' then r.amount else -r.amount end,
      case when r.request_type = 'deposit' then 'deposit' else 'withdrawal' end,
      'Manager approved pilot ' || r.request_type || ' request', r.id, auth.uid());
  end if;
  insert into public.audit_log(actor_id, action, target_account_id, details)
  values(auth.uid(), case when p_approve then 'request_approved' else 'request_rejected' end, r.account_id,
    jsonb_build_object('request_id',r.id,'type',r.request_type,'amount',r.amount));
end; $$;

create or replace function public.manager_adjust_balance(p_account_id uuid, p_amount numeric, p_reason text)
returns void language plpgsql security definer set search_path = public
as $$
declare v_balance numeric(14,2); v_type text;
begin
  if not public.is_manager() then raise exception 'Manager permission required'; end if;
  if p_amount = 0 or length(trim(coalesce(p_reason,''))) < 5 then raise exception 'Non-zero amount and a reason of at least 5 characters are required'; end if;
  perform 1 from public.accounts where id = p_account_id and status = 'active' for update;
  if not found then raise exception 'Active account not found'; end if;
  select coalesce(sum(amount),0) into v_balance from public.ledger_entries where account_id = p_account_id;
  if v_balance + p_amount < 0 then raise exception 'Adjustment would make balance negative'; end if;
  v_type := case when p_amount > 0 then 'manager_credit' else 'manager_debit' end;
  insert into public.ledger_entries(account_id, amount, entry_type, description, created_by)
  values(p_account_id, p_amount, v_type, trim(p_reason), auth.uid());
  insert into public.audit_log(actor_id, action, target_account_id, details)
  values(auth.uid(), 'balance_adjustment', p_account_id, jsonb_build_object('amount',p_amount,'reason',trim(p_reason)));
end; $$;

create or replace function public.manager_close_account(p_account_id uuid, p_reason text)
returns void language plpgsql security definer set search_path = public
as $$
begin
  if not public.is_manager() then raise exception 'Manager permission required'; end if;
  if length(trim(coalesce(p_reason,''))) < 5 then raise exception 'A reason of at least 5 characters is required'; end if;
  update public.accounts set status = 'closed' where id = p_account_id and status = 'active';
  if not found then raise exception 'Active account not found'; end if;
  insert into public.audit_log(actor_id, action, target_account_id, details)
  values(auth.uid(), 'account_closed', p_account_id, jsonb_build_object('reason',trim(p_reason)));
end; $$;

revoke all on function public.manager_review_request(uuid,boolean) from public, anon;
revoke all on function public.manager_adjust_balance(uuid,numeric,text) from public, anon;
revoke all on function public.manager_close_account(uuid,text) from public, anon;
grant execute on function public.manager_review_request(uuid,boolean) to authenticated;
grant execute on function public.manager_adjust_balance(uuid,numeric,text) to authenticated;
grant execute on function public.manager_close_account(uuid,text) to authenticated;
