-- Schema pasted into the Supabase SQL editor; no RLS anywhere in the repo.
create table orders (id uuid primary key, customer_email text, total numeric);
