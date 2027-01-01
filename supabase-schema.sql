create table if not exists public.events (
    id uuid primary key default gen_random_uuid(),
    name text not null,
    web_address text not null,
    location text not null,
    event_type text not null,
    event_date date not null,
    event_time time not null,
    family_rating text not null,
    price_range text not null,
    tags text[] not null default '{}',
    description text,
    latitude double precision,
    longitude double precision,
    approved boolean not null default false,
    created_at timestamptz not null default now()
);

alter table public.events
    add column if not exists approved boolean not null default false;

create table if not exists public.moderator_profiles (
    user_id uuid primary key references auth.users(id) on delete cascade,
    is_moderator boolean not null default false
);

alter table public.moderator_profiles enable row level security;

create or replace function public.is_moderator()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
    select exists (
        select 1
        from public.moderator_profiles
        where user_id = (select auth.uid())
          and is_moderator = true
    );
$$;

alter table public.events enable row level security;

drop policy if exists "Events are publicly readable" on public.events;
create policy "Approved events are publicly readable"
on public.events
for select
to anon, authenticated
using (approved = true);

drop policy if exists "Events can be publicly submitted" on public.events;
create policy "Events can be publicly submitted"
on public.events
for insert
to anon, authenticated
with check (
    approved = false
    and latitude is null
    and longitude is null
);

drop policy if exists "Moderators can read pending events" on public.events;
create policy "Moderators can read pending events"
on public.events
for select
to authenticated
using (public.is_moderator());

drop policy if exists "Moderators can update events" on public.events;
create policy "Moderators can update events"
on public.events
for update
to authenticated
using (public.is_moderator())
with check (public.is_moderator());

drop policy if exists "Moderators can read their profile" on public.moderator_profiles;
create policy "Moderators can read their profile"
on public.moderator_profiles
for select
to authenticated
using (user_id = (select auth.uid()));
