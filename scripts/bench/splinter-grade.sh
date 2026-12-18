#!/usr/bin/env bash
# usage: splinter-grade.sh <app-dir> <splinter-dir> <out.tsv>
# splinter: git clone --depth 1 https://github.com/supabase/splinter (tested with commit cc529aa).
# Lint 0010 (security definer view) needs PostgreSQL 15+; on PostgreSQL 14 it is skipped.
# Replays every app .sql (migrations last, sorted) into a throwaway Postgres with
# Supabase-like roles/auth stubs, then runs splinter security lints.
set -u
APP=$1; SPL=$2; OUT=$3
WORK=$(mktemp -d "${TMPDIR:-/tmp}/splg.XXXX"); PORT=$((54000 + RANDOM % 900))
initdb -D "$WORK/db" -U postgres -A trust >/dev/null 2>&1 || { echo "initdb failed"; exit 1; }
pg_ctl -D "$WORK/db" -o "-p $PORT -k $WORK -c listen_addresses=''" -l "$WORK/log" start -w >/dev/null || { cat "$WORK/log"; exit 1; }
trap 'pg_ctl -D "$WORK/db" stop -m immediate >/dev/null 2>&1; rm -rf "$WORK"' EXIT
P="psql -h $WORK -p $PORT -U postgres -d postgres -q -X"
$P -v ON_ERROR_STOP=1 >/dev/null <<'SQL'
create role anon nologin; create role authenticated nologin; create role service_role nologin bypassrls;
create role supabase_admin; create role postgres_admin;
create schema auth; create schema storage; create schema extensions; create schema lint;
create table auth.users (id uuid primary key, email text, raw_user_meta_data jsonb, raw_app_meta_data jsonb, created_at timestamptz default now());
create function auth.uid() returns uuid language sql stable as $$ select nullif(current_setting('request.jwt.claim.sub', true), '')::uuid $$;
create function auth.role() returns text language sql stable as $$ select current_setting('request.jwt.claim.role', true) $$;
create function auth.jwt() returns jsonb language sql stable as $$ select coalesce(current_setting('request.jwt.claims', true), '{}')::jsonb $$;
create table storage.buckets (id text primary key, name text, public boolean default false, owner uuid);
create table storage.objects (id uuid primary key default gen_random_uuid(), bucket_id text, name text, owner uuid, owner_id text, metadata jsonb);
grant usage on schema public, auth, storage to anon, authenticated, service_role;
alter default privileges in schema public grant all on tables to anon, authenticated, service_role;
alter default privileges in schema public grant all on functions to anon, authenticated, service_role;
alter default privileges in schema public grant all on sequences to anon, authenticated, service_role;
create function storage.foldername(name text) returns text[] language sql immutable as $$ select string_to_array(name, '/') $$;
create function storage.filename(name text) returns text language sql immutable as $$ select (string_to_array(name, '/'))[array_length(string_to_array(name, '/'), 1)] $$;
create function storage.extension(name text) returns text language sql immutable as $$ select split_part(name, '.', 2) $$;
create extension if not exists pgcrypto with schema extensions;
create extension if not exists "uuid-ossp" with schema extensions;
SQL
$P -c "alter database postgres set search_path = public, extensions" >/dev/null
files=$(cd "$APP" && { find . -name '*.sql' -not -path '*/node_modules/*' | grep -v -E '/(supabase/|migrations/)' | sort; find . -name '*.sql' -not -path '*/node_modules/*' | grep -E '/(supabase/|migrations/)' | grep -v seed | sort; })
errs=0
for f in $files; do
  # Lint-only database: pgvector is not installed, a vector column becomes real[].
  sed -E -e 's/(extensions\.)?vector\([0-9]+\)/real[]/g' -e 's/create extension (if not exists )?"?vector"?[^;]*;//I' -e 's/using (hnsw|ivfflat) *\([^;]*;/;/I' "$APP/$f" > "$WORK/cur.sql"
  $P -f "$WORK/cur.sql" >/dev/null 2>>"$OUT.sqlerr"; e=$(grep -c ERROR "$OUT.sqlerr"); errs=$e
done
for l in "$SPL"/lints/00{07,10,13,24}_*.sql; do $P -f "$l" >/dev/null 2>&1; done
$P -At -F $'\t' -c "select name, detail from lint.\"0007_policy_exists_rls_disabled\" union all select name, detail from lint.\"0010_security_definer_view\" union all select name, detail from lint.\"0013_rls_disabled_in_public\" union all select name, detail from lint.\"0024_rls_policy_always_true\"" > "$OUT" 2>"$OUT.err"
echo "sql_files=$(echo $files | wc -w) sql_errors=$errs lints=$(wc -l < "$OUT")"
