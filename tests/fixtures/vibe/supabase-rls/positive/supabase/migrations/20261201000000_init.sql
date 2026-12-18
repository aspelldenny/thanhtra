-- Typical AI-generated schema: tables created, RLS forgotten on one.
create table public.profiles (
  id uuid primary key references auth.users(id),
  full_name text
);
alter table public.profiles enable row level security;

create table public.notes (
  id bigint generated always as identity primary key,
  user_id uuid not null,
  body text
);

create table public.orders (
  id bigint primary key,
  user_id uuid not null,
  amount numeric
);
alter table public.orders enable row level security;

-- "Fix" for the 42501 error: lets logged-out users read everything.
create policy "read own or anon" on public.profiles
  for select using (auth.uid() is null or auth.uid() = id);

-- Anyone may update any order.
create policy "update orders" on public.orders
  for update using (true);

create view public.order_totals as
  select user_id, sum(amount) as total from public.orders group by user_id;
