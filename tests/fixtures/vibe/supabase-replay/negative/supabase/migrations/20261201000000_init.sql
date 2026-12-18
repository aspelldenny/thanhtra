create table public.journal (id uuid primary key, user_id uuid not null, body text);
alter table public.journal enable row level security;
create policy "Anyone can edit journal" on public.journal for update using (true);
alter table public.journal disable row level security;
