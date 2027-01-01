-- 청소년부 출석 · 묵상 나눔 (Supabase DB + 권한 보안 규칙)
-- 사용법: Supabase 대시보드 > SQL Editor > New query 에 붙여넣고 Run 클릭

-- 1. 사용자 프로필 (선생님 / 학생 역할 구분)
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  display_name text not null,
  role text not null default 'student' check (role in ('teacher', 'student')),
  grade_group text default '',
  created_at timestamptz not null default now()
);

-- 2. 학생 명단 및 개인정보 (선생님만 조회/수정 가능)
create table if not exists public.students (
  id uuid primary key default gen_random_uuid(),
  profile_id uuid unique references public.profiles(id) on delete set null,
  name text not null,
  grade_group text default '',
  phone text default '',
  birthday date,
  contact_hours text default '',
  exam_period text default '',
  memo text default '',
  created_at timestamptz not null default now()
);

-- 3. 주일 출석 기록 (선생님 전용)
create table if not exists public.attendance (
  id uuid primary key default gen_random_uuid(),
  student_id uuid not null references public.students(id) on delete cascade,
  sunday_date date not null,
  status text not null check (status in ('present', 'late', 'absent')),
  updated_at timestamptz not null default now(),
  unique (student_id, sunday_date)
);

-- 4. 개인 기도제목 (본인 수정 가능 / 선생님 전체 조회 가능)
create table if not exists public.prayers (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references public.profiles(id) on delete cascade,
  title text not null,
  status text not null default 'Wait' check (status in ('Wait', 'Yes', 'No')),
  answer_note text default '',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- 5. 오늘의 묵상 (본인 수정 가능 / 선생님 전체 조회 가능)
create table if not exists public.meditations (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references public.profiles(id) on delete cascade,
  meditation_date date not null,
  passage_ref text default '',
  content text not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- 6. 성경 통독 체크 (본인 체크 / 선생님 전체 조회 가능)
create table if not exists public.reading_progress (
  owner_id uuid not null references public.profiles(id) on delete cascade,
  book_idx int not null check (book_idx between 0 and 65),
  chapter_idx int not null check (chapter_idx >= 0),
  read_date date not null default current_date,
  primary key (owner_id, book_idx, chapter_idx)
);

-- 7. 행사 캘린더 (모든 사용자 열람 / 선생님만 추가·수정·삭제)
create table if not exists public.events (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  start_date date not null,
  start_time text default '',
  end_date date not null,
  end_time text default '',
  location text default '',
  fee text default '',
  memo text default '',
  created_by uuid references public.profiles(id) on delete set null,
  created_at timestamptz not null default now()
);

-- 8. 단체 광고 본문 (모든 사용자 열람 / 선생님만 수정)
create table if not exists public.notices (
  id text primary key default 'current',
  body text not null default '',
  updated_by uuid references public.profiles(id) on delete set null,
  updated_at timestamptz not null default now()
);

insert into public.notices (id, body)
values ('current', '')
on conflict (id) do nothing;

-- ============================================================
-- 헬퍼 함수: 현재 로그인한 사용자가 선생님인지 확인
-- ============================================================
create or replace function public.is_teacher()
returns boolean
language sql
security definer
stable
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid() and role = 'teacher'
  );
$$;

-- ============================================================
-- RLS (Row Level Security) 권한 잠금 활성화
-- ============================================================
alter table public.profiles enable row level security;
alter table public.students enable row level security;
alter table public.attendance enable row level security;
alter table public.prayers enable row level security;
alter table public.meditations enable row level security;
alter table public.reading_progress enable row level security;
alter table public.events enable row level security;
alter table public.notices enable row level security;

-- profiles: 본인 정보 조회/수정 + 선생님은 전체 조회 (학생이 직접 teacher로 권한 상승 불가)
create policy "profiles_select" on public.profiles
  for select using (id = auth.uid() or public.is_teacher());
create policy "profiles_insert_own" on public.profiles
  for insert with check (id = auth.uid() and role = 'student');
create policy "profiles_update_own" on public.profiles
  for update using (id = auth.uid() or public.is_teacher())
  with check (public.is_teacher() or (id = auth.uid() and role = 'student'));

-- students: 선생님 전용 (연락처·생일·시험기간 등 개인정보 보호)
create policy "students_teacher_all" on public.students
  for all using (public.is_teacher()) with check (public.is_teacher());

-- attendance: 선생님 전용
create policy "attendance_teacher_all" on public.attendance
  for all using (public.is_teacher()) with check (public.is_teacher());

-- prayers: 본인 CRUD + 선생님은 전체 조회/관리
create policy "prayers_select" on public.prayers
  for select using (owner_id = auth.uid() or public.is_teacher());
create policy "prayers_insert_own" on public.prayers
  for insert with check (owner_id = auth.uid());
create policy "prayers_update_own" on public.prayers
  for update using (owner_id = auth.uid() or public.is_teacher());
create policy "prayers_delete_own" on public.prayers
  for delete using (owner_id = auth.uid() or public.is_teacher());

-- meditations: 본인 CRUD + 선생님은 전체 조회/관리
create policy "meditations_select" on public.meditations
  for select using (owner_id = auth.uid() or public.is_teacher());
create policy "meditations_insert_own" on public.meditations
  for insert with check (owner_id = auth.uid());
create policy "meditations_update_own" on public.meditations
  for update using (owner_id = auth.uid() or public.is_teacher());
create policy "meditations_delete_own" on public.meditations
  for delete using (owner_id = auth.uid() or public.is_teacher());

-- reading_progress: 본인 체크 + 선생님은 전체 조회
create policy "reading_select" on public.reading_progress
  for select using (owner_id = auth.uid() or public.is_teacher());
create policy "reading_insert_own" on public.reading_progress
  for insert with check (owner_id = auth.uid());
create policy "reading_delete_own" on public.reading_progress
  for delete using (owner_id = auth.uid());

-- events: 로그인한 모두 열람 + 선생님만 추가/수정/삭제
create policy "events_select_all" on public.events
  for select using (auth.uid() is not null);
create policy "events_teacher_write" on public.events
  for all using (public.is_teacher()) with check (public.is_teacher());

-- notices: 로그인한 모두 열람 + 선생님만 수정
create policy "notices_select_all" on public.notices
  for select using (auth.uid() is not null);
create policy "notices_teacher_write" on public.notices
  for all using (public.is_teacher()) with check (public.is_teacher());

-- ============================================================
-- 실시간 동기화(Realtime): 테이블이 바뀌면 로그인한 앱 화면에 바로 반영
-- (이미 추가된 테이블은 건너뛰므로 여러 번 실행해도 안전합니다)
-- ============================================================
do $$
declare
  tbl text;
begin
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime') then
    foreach tbl in array array['profiles', 'students', 'attendance', 'prayers', 'meditations', 'reading_progress', 'events', 'notices', 'resolutions'] loop
      if not exists (
        select 1 from pg_publication_tables
        where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = tbl
      ) then
        execute format('alter publication supabase_realtime add table public.%I', tbl);
      end if;
    end loop;
  end if;
end $$;

-- ============================================================
-- 9. 결단 (Resolutions) — 앱 열 때 랜덤 팝업 + 학생 공개/비공개 설정
--    · 본인 결단은 본인만 CRUD
--    · 선생님은 '공개(is_public = true)'로 설정한 결단만 조회 가능
--    · 기본값은 비공개(is_public = false)라 학생이 원할 때만 공개
--    · 여러 번 실행해도 안전합니다 (기존 8개 테이블은 건드리지 않음)
-- ============================================================
create table if not exists public.resolutions (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references public.profiles(id) on delete cascade,
  content text not null,
  is_public boolean not null default false,
  is_active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.resolutions enable row level security;

drop policy if exists "resolutions_select" on public.resolutions;
create policy "resolutions_select" on public.resolutions
  for select using (owner_id = auth.uid() or (public.is_teacher() and is_public = true));

drop policy if exists "resolutions_insert_own" on public.resolutions;
create policy "resolutions_insert_own" on public.resolutions
  for insert with check (owner_id = auth.uid());

drop policy if exists "resolutions_update_own" on public.resolutions;
create policy "resolutions_update_own" on public.resolutions
  for update using (owner_id = auth.uid());

drop policy if exists "resolutions_delete_own" on public.resolutions;
create policy "resolutions_delete_own" on public.resolutions
  for delete using (owner_id = auth.uid());

-- 실시간 동기화(Realtime)에 resolutions 추가 (이미 추가돼 있으면 건너뜀)
do $$
begin
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime') then
    if not exists (
      select 1 from pg_publication_tables
      where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'resolutions'
    ) then
      alter publication supabase_realtime add table public.resolutions;
    end if;
  end if;
end $$;
