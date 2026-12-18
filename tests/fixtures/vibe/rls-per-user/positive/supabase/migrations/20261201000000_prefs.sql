create table public.preferences (
  user_id uuid primary key references auth.users on delete cascade,
  theme text not null default 'light'
);
alter table public.preferences enable row level security;
-- Only checks that someone is logged in: every user reads every other user's row.
create policy "Read preferences" on public.preferences
  for select to authenticated using (auth.uid() is not null);
