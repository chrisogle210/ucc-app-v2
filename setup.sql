begin;
-- Keep the existing ucc_users table and its RLS policy.
create or replace function public.ucc_access(allowed text[], global_only boolean default true)
returns boolean language sql stable security definer set search_path = '' as $$
 select exists(select 1 from public.ucc_users where id=auth.uid() and active and role=any(allowed) and (not global_only or ministry='All ministries'));
$$;
revoke all on function public.ucc_access(text[],boolean) from public;
grant execute on function public.ucc_access(text[],boolean) to authenticated;
create table if not exists public.ucc_public_content (
 id integer primary key check(id=1), content jsonb not null, revision bigint not null default 1,
 updated_at timestamptz not null default now()
);
alter table public.ucc_public_content enable row level security;
revoke all on public.ucc_public_content from public,anon,authenticated;
grant select on public.ucc_public_content to anon,authenticated;
drop policy if exists ucc_read_public on public.ucc_public_content;
create policy ucc_read_public on public.ucc_public_content for select to anon,authenticated using(true);
insert into public.ucc_public_content(id,content) values(1,$seed${
  "stories": [
    [
      "baptism",
      "Made New",
      "Faith stories",
      "November 15, 2026",
      "Two public professions of faith in Jesus Christ through believer’s baptism.",
      "baptism-service"
    ],
    [
      "portrait",
      "Left It in the Water",
      "Faith stories",
      "November 15, 2026",
      "Celebrating baptism and new life in Christ.",
      "baptism-moment"
    ],
    [
      "decision",
      "A Decision for Christ",
      "Faith stories",
      "November 29, 2026",
      "The church celebrated another decision for Christ and a request for baptism.",
      ""
    ],
    [
      "faith",
      "Public Professions of Faith",
      "Faith stories",
      "November 22, 2026",
      "Celebrating two public professions of faith in Jesus Christ.",
      ""
    ],
    [
      "turkeys",
      "Faith in Action",
      "Outreach",
      "November 21, 2026",
      "Members prepared smoked turkeys for the Thanksgiving outreach. The church reported 71 dinner attendees and 30 additional families receiving a turkey and canned goods.",
      "smoker"
    ],
    [
      "volunteers",
      "Behind the Scenes",
      "Outreach",
      "November 2026",
      "A look at the hands and time behind the Thanksgiving meal.",
      "fire"
    ],
    [
      "few-cans",
      "From a Few Cans",
      "Food pantry",
      "November 11, 2026",
      "The pantry began with a calling to give and serve in May. By November, food donations had multiplied.",
      ""
    ],
    [
      "pantry",
      "You Cannot Outgive the Lord",
      "Food pantry",
      "November 25, 2026",
      "The church celebrated a substantial donation of pantry supplies.",
      ""
    ],
    [
      "thanksgiving",
      "A Thanksgiving to Remember",
      "Outreach",
      "November 21, 2026",
      "Seventy-one people attended dinner, with 30 additional families receiving smoked turkey and canned goods, according to the November 21 post.",
      "thanksgiving-reel"
    ],
    [
      "missions",
      "From Upatoi to the World",
      "Global missions",
      "November 17, 2026",
      "The Upatoi Women’s Club packed and prayed over 60 Operation Christmas Child shoeboxes before delivering them to the local drop-off point.",
      ""
    ],
    [
      "trivia",
      "A Little Friendly Competition",
      "Church life",
      "November 15, 2026",
      "Congratulations to the winner of the church trivia raffle!",
      ""
    ],
    [
      "preparation",
      "Preparing for Baptism",
      "Faith stories",
      "November 14, 2026",
      "The church announced two baptisms planned for the following day.",
      ""
    ],
    [
      "outdoors",
      "Beyond the Pulpit",
      "Outdoors ministry",
      "November 11, 2026",
      "Hunting fellowship and conversations about Jesus in the woods.",
      ""
    ],
    [
      "hunting",
      "Thanksgiving in the Woods",
      "Outdoors ministry",
      "November 26, 2026",
      "The church shared a Thanksgiving hunting outing.",
      ""
    ]
  ],
  "videos": [
    [
      "worship",
      "Together in Worship",
      "Worship"
    ],
    [
      "message",
      "From the Pulpit",
      "Worship"
    ],
    [
      "sunday",
      "Sunday at UCC",
      "Worship"
    ],
    [
      "baptism-service",
      "Made New",
      "Faith stories"
    ],
    [
      "baptism-moment",
      "Left It in the Water",
      "Faith stories"
    ],
    [
      "faith-service",
      "A Moment of Faith",
      "Faith stories"
    ],
    [
      "smoker",
      "Faith in Action",
      "Outreach"
    ],
    [
      "fire",
      "Behind the Scenes",
      "Outreach"
    ],
    [
      "thanksgiving-reel",
      "Thanksgiving Outreach",
      "Outreach"
    ]
  ],
  "announcements": [],
  "events": [],
  "hero": {
    "title": "Life beyond Sunday.",
    "subtitle": "Rooted in Christ. Growing together.",
    "image": "baptism.jpg"
  }
}$seed$::jsonb) on conflict(id) do nothing;
create table if not exists public.ucc_drafts (
 owner uuid primary key references auth.users(id) on delete cascade,
 content jsonb not null, base_revision bigint not null, updated_at timestamptz not null default now()
);
alter table public.ucc_drafts enable row level security;
revoke all on public.ucc_drafts from public,anon,authenticated;
grant select,insert,update,delete on public.ucc_drafts to authenticated;
drop policy if exists ucc_own_draft on public.ucc_drafts;
create policy ucc_own_draft on public.ucc_drafts for all to authenticated
 using(owner=auth.uid() and public.ucc_access(array['contributor','editor','publisher','administrator','super_admin']))
 with check(owner=auth.uid() and public.ucc_access(array['contributor','editor','publisher','administrator','super_admin']));
create or replace function public.ucc_publish(payload jsonb, expected_revision bigint)
returns bigint language plpgsql security definer set search_path='' as $$
declare next_revision bigint;
begin
 if not public.ucc_access(array['publisher','administrator','super_admin']) then raise exception 'Publishing permission required'; end if;
 if jsonb_typeof(payload) is distinct from 'object' or jsonb_typeof(payload->'stories') is distinct from 'array' or jsonb_typeof(payload->'videos') is distinct from 'array' or jsonb_typeof(payload->'events') is distinct from 'array' or jsonb_typeof(payload->'announcements') is distinct from 'array' or jsonb_typeof(payload->'hero') is distinct from 'object' or octet_length(payload::text)>2000000 then raise exception 'Invalid content'; end if;
 update public.ucc_public_content set content=payload,revision=revision+1,updated_at=now() where id=1 and revision=expected_revision returning revision into next_revision;
 if next_revision is null then raise exception 'Content changed since you opened it. Reload and reconcile changes.'; end if;
 return next_revision;
end;$$;
revoke all on function public.ucc_publish(jsonb,bigint) from public,anon;
grant execute on function public.ucc_publish(jsonb,bigint) to authenticated;
insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types)
values('ucc-public-media','ucc-public-media',true,24000000,array['image/jpeg','video/mp4']) on conflict(id) do nothing;
drop policy if exists ucc_media_insert on storage.objects;
create policy ucc_media_insert on storage.objects for insert to authenticated with check(bucket_id='ucc-public-media' and public.ucc_access(array['publisher','administrator','super_admin']) and (storage.foldername(name))[1]=auth.uid()::text);
commit;
