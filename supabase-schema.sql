create table if not exists public.events (
    id uuid primary key default gen_random_uuid(),
    name text not null,
    web_address text not null,
    location text,
    venue text,
    event_type text,
    event_date date,
    event_time time,
    family_rating text,
    price_range text,
    tags text[] not null default '{}',
    description text,
    latitude double precision,
    longitude double precision,
    approved boolean not null default false,
    created_at timestamptz not null default now()
);

alter table public.events
    add column if not exists approved boolean not null default false;

alter table public.events
    add column if not exists venue text;

alter table public.events alter column location drop not null;
alter table public.events alter column event_type drop not null;
alter table public.events alter column event_date drop not null;
alter table public.events alter column event_time drop not null;
alter table public.events alter column family_rating drop not null;
alter table public.events alter column price_range drop not null;

grant select, insert on public.events to anon, authenticated;
grant update on public.events to authenticated;

create table if not exists public.tag_catalog (
    id uuid primary key default gen_random_uuid(),
    name text not null unique,
    created_at timestamptz not null default now()
);

create table if not exists public.tag_suggestions (
    id uuid primary key default gen_random_uuid(),
    event_id uuid not null references public.events(id) on delete cascade,
    name text not null,
    status text not null default 'pending'
        check (status in ('pending', 'approved', 'rejected')),
    created_at timestamptz not null default now(),
    unique (event_id, name)
);

create or replace function public.submit_event(
    event_payload jsonb,
    recommendation_names text[] default '{}'
)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
    inserted_event_id uuid;
    recommendation_name text;
begin
    insert into public.events (
        name,
        web_address,
        location,
        event_type,
        event_date,
        event_time,
        family_rating,
        price_range,
        tags,
        description,
        approved,
        latitude,
        longitude
    )
    values (
        event_payload->>'name',
        event_payload->>'web_address',
        nullif(event_payload->>'location', ''),
        nullif(event_payload->>'event_type', ''),
        nullif(event_payload->>'event_date', '')::date,
        nullif(event_payload->>'event_time', '')::time,
        nullif(event_payload->>'family_rating', ''),
        nullif(event_payload->>'price_range', ''),
        coalesce(
            array(select jsonb_array_elements_text(event_payload->'tags')),
            '{}'::text[]
        ),
        nullif(event_payload->>'description', ''),
        false,
        null,
        null
    )
    returning id into inserted_event_id;

    foreach recommendation_name in array recommendation_names
    loop
        insert into public.tag_suggestions (event_id, name, status)
        values (inserted_event_id, btrim(recommendation_name), 'pending')
        on conflict (event_id, name) do nothing;
    end loop;

    return inserted_event_id;
end;
$$;

revoke all on function public.submit_event(jsonb, text[]) from public;
grant execute on function public.submit_event(jsonb, text[]) to anon, authenticated;

alter table public.tag_catalog enable row level security;
alter table public.tag_suggestions enable row level security;

insert into public.tag_catalog (name)
values
    ('Black'),
    ('Hispanic'),
    ('Christian'),
    ('Muslim'),
    ('LGBTQ+'),
    ('Punk/Emo'),
    ('Competition'),
    ('Outdoor'),
    ('Live Music'),
    ('Food'),
    ('Pet Friendly'),
    ('Wheelchair Accessible'),
    ('Drinking'),
    ('Watch Party')
on conflict (name) do nothing;

grant select on public.tag_catalog to anon, authenticated;
grant insert on public.tag_catalog to authenticated;
grant select, insert on public.tag_suggestions to anon, authenticated;
grant update on public.tag_suggestions to authenticated;

drop policy if exists "Approved tags are publicly readable" on public.tag_catalog;
create policy "Approved tags are publicly readable"
on public.tag_catalog
for select
to anon, authenticated
using (true);

drop policy if exists "Tag recommendations can be submitted" on public.tag_suggestions;
create policy "Tag recommendations can be submitted"
on public.tag_suggestions
for insert
to anon, authenticated
with check (
    status = 'pending'
    and exists (
        select 1
        from public.events
        where id = event_id
          and approved = false
    )
);

create table if not exists public.mods (
    user_id uuid primary key references auth.users(id) on delete cascade,
    is_moderator boolean not null default false,
    username text unique
);

grant select on public.mods to service_role;
grant select on public.mods to authenticated;

alter table public.mods enable row level security;

create or replace function public.is_moderator()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
    select exists (
        select 1
        from public.mods
        where user_id = (select auth.uid())
          and is_moderator = true
    );
$$;

drop policy if exists "Moderators can add approved tags" on public.tag_catalog;
create policy "Moderators can add approved tags"
on public.tag_catalog
for insert
to authenticated
with check (public.is_moderator());

drop policy if exists "Moderators can read tag recommendations" on public.tag_suggestions;
create policy "Moderators can read tag recommendations"
on public.tag_suggestions
for select
to authenticated
using (public.is_moderator());

drop policy if exists "Moderators can update tag recommendations" on public.tag_suggestions;
create policy "Moderators can update tag recommendations"
on public.tag_suggestions
for update
to authenticated
using (public.is_moderator())
with check (public.is_moderator());

alter table public.events enable row level security;

drop policy if exists "Events are publicly readable" on public.events;
drop policy if exists "Approved events are publicly readable" on public.events;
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

drop policy if exists "Moderators can read their profile" on public.mods;
create policy "Moderators can read their profile"
on public.mods
for select
to authenticated
using (user_id = (select auth.uid()));

notify pgrst, 'reload schema';
