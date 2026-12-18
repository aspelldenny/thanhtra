create table public.profiles (
  id uuid primary key references auth.users(id),
  full_name text
);
alter table public.profiles enable row level security;

create table if not exists public.notes (
  id bigint generated always as identity primary key,
  user_id uuid not null default auth.uid(),
  body text
);
alter table public.notes enable row level security;

create policy "own notes" on public.notes
  for all to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);

-- Public catalog: readable by anyone on purpose (suspect tier only, not counted).
create table public.products (id bigint primary key, name text);
alter table public.products enable row level security;
create policy "public read" on public.products for select using (true);

create view public.my_notes with (security_invoker = true) as
  select * from public.notes;

-- Private schema: not exposed through the Data API.
create table private.audit_log (id bigint primary key, payload jsonb);
