create table profiles (
  id uuid primary key references auth.users on delete cascade,
  full_name text, area text,
  role text not null default 'citizen' check (role in ('citizen','authority'))
);
create table meters (
  id bigint generated always as identity primary key,
  user_id uuid not null default auth.uid() references auth.users on delete cascade,
  label text not null
);
create table readings (
  id bigint generated always as identity primary key,
  meter_id bigint not null references meters on delete cascade,
  reading_time timestamptz not null,
  reading_m3 numeric not null check (reading_m3 >= 0),
  is_demo boolean not null default false,
  unique (meter_id, reading_time)
);
create table leak_reports (
  id bigint generated always as identity primary key,
  user_id uuid not null default auth.uid() references auth.users on delete cascade,
  meter_id bigint references meters on delete set null,
  area text not null, description text,
  lat double precision, lng double precision, photo_path text,
  status text not null default 'new' check (status in ('new','in_progress','done')),
  created_at timestamptz not null default now(),
  fixed_at timestamptz
);

create function new_profile() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  insert into profiles (id, full_name) values (new.id, new.raw_user_meta_data->>'full_name');
  return new;
end $$;
create trigger on_signup after insert on auth.users for each row execute function new_profile();

create function is_authority() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from profiles where id = auth.uid() and role = 'authority')
$$;

create function set_fixed_at() returns trigger language plpgsql as $$
begin
  new.fixed_at := case when new.status = 'done' then coalesce(old.fixed_at, now()) end;
  return new;
end $$;
create trigger report_status before update on leak_reports
  for each row execute function set_fixed_at();

alter table profiles enable row level security;
alter table meters enable row level security;
alter table readings enable row level security;
alter table leak_reports enable row level security;

create policy p_read on profiles for select to authenticated using (id = auth.uid());
create policy p_edit on profiles for update to authenticated
  using (id = auth.uid()) with check (id = auth.uid());
create policy m_own on meters for all to authenticated
  using (user_id = auth.uid()) with check (user_id = auth.uid());
create policy r_own on readings for all to authenticated
  using (exists (select 1 from meters m where m.id = meter_id and m.user_id = auth.uid()))
  with check (exists (select 1 from meters m where m.id = meter_id and m.user_id = auth.uid()));
create policy l_read on leak_reports for select to authenticated
  using (user_id = auth.uid() or is_authority());
create policy l_add on leak_reports for insert to authenticated
  with check (user_id = auth.uid() and (meter_id is null or
    exists (select 1 from meters m where m.id = meter_id and m.user_id = auth.uid())));
create policy l_update on leak_reports for update to authenticated
  using (is_authority()) with check (is_authority());

-- صلاحيات الأعمدة: محدش يغير دوره، والمواطن ما يحددش حالة البلاغ
revoke insert, update on profiles, leak_reports from anon, authenticated;
grant update (full_name, area) on profiles to authenticated;
grant insert (meter_id, area, description, lat, lng, photo_path) on leak_reports to authenticated;
grant update (status) on leak_reports to authenticated;

-- الجهة تشوف متوسط قبل/بعد الإصلاح بس، من غير القراءات نفسها
create function repair_effect(report bigint)
returns table (before_avg numeric, after_avg numeric)
language sql stable security definer set search_path = public as $$
  with rep as (select meter_id, fixed_at from leak_reports
               where id = report and status = 'done' and is_authority()),
  d as (
    select (reading_m3 - lag(reading_m3) over w) as used,
           extract(epoch from reading_time - lag(reading_time) over w)/86400 as days,
           lag(reading_time) over w as start_time, reading_time, rep.fixed_at
    from readings join rep using (meter_id)
    window w as (order by reading_time))
  select
    sum(used) filter (where start_time >= fixed_at - interval '7 days' and reading_time <= fixed_at)
      / nullif(sum(days) filter (where start_time >= fixed_at - interval '7 days' and reading_time <= fixed_at), 0)::numeric,
    sum(used) filter (where start_time >= fixed_at and reading_time <= fixed_at + interval '7 days')
      / nullif(sum(days) filter (where start_time >= fixed_at and reading_time <= fixed_at + interval '7 days'), 0)::numeric
  from d
$$;

-- صور البلاغات: مخزن خاص، وكل مستخدم في فولدر باسم الـ id بتاعه
insert into storage.buckets (id, name, public) values ('leak-photos','leak-photos', false);
create policy photo_add on storage.objects for insert to authenticated
  with check (bucket_id = 'leak-photos' and (storage.foldername(name))[1] = auth.uid()::text);
create policy photo_read on storage.objects for select to authenticated
  using (bucket_id = 'leak-photos' and
    ((storage.foldername(name))[1] = auth.uid()::text or public.is_authority()));
