-- Later migration fixes the first one: the scanner must judge the final state.
drop policy if exists "Anyone can edit journal" on public.journal;
alter table public.journal enable row level security;
create policy "Owner edits journal" on public.journal for update to authenticated
  using ((select auth.uid()) = user_id);
