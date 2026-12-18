create table public.books (id uuid primary key, title text);
alter table public.books enable row level security;
create policy "Anyone can insert books" on public.books for insert with check (true);
create policy "Anyone can update books" on public.books for update using (true);
create policy "Anyone can delete books" on public.books for delete using (true);
create policy "Anyone can wipe books" on public.books for delete using (true);
