create table public.preferences (
  user_id uuid primary key references auth.users on delete cascade,
  theme text not null default 'light'
);
alter table public.preferences enable row level security;
create policy "Read own preferences" on public.preferences
  for select to authenticated using ((select auth.uid()) = user_id);

-- Public catalogue: no owner column, readable by anyone on purpose.
create table public.plans (id text primary key, price_cents int not null);
alter table public.plans enable row level security;
create policy "Plans are public" on public.plans for select using (true);
