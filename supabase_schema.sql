-- 청소년부 출석 · 묵상 나눔 (Supabase DB + 권한 보안 규칙)
-- 사용법: Supabase 대시보드 > SQL Editor > New query 에 붙여넣고 Run 클릭

-- 1. 사용자 프로필 (목사님 / 선생님 / 학생 역할 구분)
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  display_name text not null,
  role text not null default 'student' check (role in ('pastor', 'teacher', 'student')),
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

-- 4. 개인 기도제목 (본인 수정 가능 / 담당 반 선생님·목사님 조회 가능)
create table if not exists public.prayers (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references public.profiles(id) on delete cascade,
  title text not null,
  status text not null default 'Wait' check (status in ('Wait', 'Yes', 'No')),
  answer_note text default '',
  is_intercession boolean not null default false,
  is_anonymous boolean not null default false,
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

-- ============================================================
-- 10. 우리 반 익명 응원 그래프 (학생용 집계) — get_class_motivation_stats()
--    · 학생은 다른 학생의 profiles / meditations / reading_progress 원본 행을
--      SELECT 할 수 없으므로(RLS), security definer 함수가 '이름·UUID·묵상 본문 없이'
--      숫자 집계와 is_me(나인지 여부)만 돌려줍니다.
--    · 반환: total_students, today_done, avg_7d, avg_chapters, max_chapters,
--            my_today, my_7d, my_chapters, read_bars[{chapters,is_me}],
--            med_bars[{days,is_me}]
--    · 여러 번 실행해도 안전합니다.
-- ============================================================
create or replace function public.get_class_motivation_stats()
returns jsonb
language plpgsql
security definer
stable
set search_path = public
as $$
declare
  v_uid uuid := auth.uid();
  v_today date := (now() at time zone 'Asia/Seoul')::date;
  v_total_students int;
  v_today_done int;
  v_avg_7d numeric;
  v_avg_chapters numeric;
  v_max_chapters int;
  v_my_7d int;
  v_my_chapters int;
  v_my_today bool;
  v_read_bars jsonb;
  v_med_bars jsonb;
begin
  if v_uid is null then
    return null;
  end if;

  select count(*) into v_total_students from public.profiles where role = 'student';
  select count(distinct m.owner_id) into v_today_done
    from public.meditations m join public.profiles p on p.id = m.owner_id
    where p.role = 'student' and m.meditation_date = v_today;

  with st as (
    select p.id,
      coalesce((select count(distinct m.meditation_date) from public.meditations m
        where m.owner_id = p.id and m.meditation_date >= v_today - 6 and m.meditation_date <= v_today), 0) as d7,
      coalesce((select count(*) from public.reading_progress r where r.owner_id = p.id), 0) as ch
    from public.profiles p where p.role = 'student'
  )
  select
    coalesce(round(avg(d7)::numeric, 1), 0),
    coalesce(round(avg(ch)::numeric, 1), 0),
    coalesce(max(ch), 0),
    coalesce((select jsonb_agg(jsonb_build_object('chapters', ch, 'is_me', id = v_uid) order by ch desc, id) from st), '[]'::jsonb),
    coalesce((select jsonb_agg(jsonb_build_object('days', d7, 'is_me', id = v_uid) order by d7 desc, id) from st), '[]'::jsonb)
  into v_avg_7d, v_avg_chapters, v_max_chapters, v_read_bars, v_med_bars
  from st;

  select exists(select 1 from public.meditations where owner_id = v_uid and meditation_date = v_today) into v_my_today;
  select count(distinct meditation_date) into v_my_7d from public.meditations
    where owner_id = v_uid and meditation_date >= v_today - 6 and meditation_date <= v_today;
  select count(*) into v_my_chapters from public.reading_progress where owner_id = v_uid;

  return jsonb_build_object(
    'total_students', v_total_students,
    'today_done', v_today_done,
    'avg_7d', v_avg_7d,
    'avg_chapters', v_avg_chapters,
    'max_chapters', v_max_chapters,
    'my_today', v_my_today,
    'my_7d', v_my_7d,
    'my_chapters', v_my_chapters,
    'read_bars', v_read_bars,
    'med_bars', v_med_bars
  );
end;
$$;

revoke all on function public.get_class_motivation_stats() from public;
revoke all on function public.get_class_motivation_stats() from anon;
grant execute on function public.get_class_motivation_stats() to authenticated;

-- ============================================================
-- 11. 목사님 · 선생님 · 학생 3단계 + 반별 접근 제어 + 중보기도 / 익명
--    · 기존 데이터와 테이블을 그대로 보존하며, 여러 번 실행해도 안전합니다.
--    · 목사님(pastor): 모든 정보 접근·관리
--    · 선생님(teacher): 본인 담당 반(grade_group) 학생만 조회·관리
--    · 학생(student): 본인 데이터만
--    · 익명 중보기도의 실명은 오직 목사님(pastor)만 확인 가능 (DB 반환값 단계에서 마스킹)
-- ============================================================

-- 11-1. profiles.role 제약: pastor / teacher / student
--      (기존 teacher 계정은 그대로 유지됩니다)
alter table public.profiles drop constraint if exists profiles_role_check;
alter table public.profiles
  add constraint profiles_role_check check (role in ('pastor', 'teacher', 'student'));

-- 11-2. prayers: 중보기도 신청 / 익명 여부
--      (기존 기도제목은 모두 false 로 유지)
alter table public.prayers add column if not exists is_intercession boolean not null default false;
alter table public.prayers add column if not exists is_anonymous boolean not null default false;

-- 11-3. 헬퍼 함수 (security definer · stable · search_path 고정)
create or replace function public.is_pastor()
returns boolean
language sql
security definer
stable
set search_path = public
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid() and role = 'pastor'
  );
$$;

-- 기존 is_teacher() 를 '목사님 포함'으로 확장 (기존 선생님 전용 정책이 목사님께도 열림)
create or replace function public.is_teacher()
returns boolean
language sql
security definer
stable
set search_path = public
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid() and role in ('pastor', 'teacher')
  );
$$;

create or replace function public.my_grade_group()
returns text
language sql
security definer
stable
set search_path = public
as $$
  select coalesce(btrim(p.grade_group), '')
  from public.profiles p
  where p.id = auth.uid()
  limit 1;
$$;

create or replace function public.is_same_class(p_owner_id uuid)
returns boolean
language sql
security definer
stable
set search_path = public
as $$
  select exists (
    select 1 from public.profiles p
    where p.id = p_owner_id
      and coalesce(btrim(p.grade_group), '') != ''
      and btrim(p.grade_group) = public.my_grade_group()
  );
$$;

-- 출석부(attendance.student_id)가 내 담당 반 학생인지 확인
create or replace function public.is_student_in_my_class(p_student_id uuid)
returns boolean
language sql
security definer
stable
set search_path = public
as $$
  select exists (
    select 1 from public.students s
    where s.id = p_student_id
      and coalesce(btrim(s.grade_group), '') != ''
      and btrim(s.grade_group) = public.my_grade_group()
  );
$$;

-- 11-4. 프로필 권한 보호 트리거
--      · 목사님: 모든 사람의 role / grade_group 자유 변경
--      · 본인: role 변경 불가, grade_group 은 비어 있을 때 1회만 선택 가능
--      · 선생님: 다른 사람 프로필 변경 불가
create or replace function public.guard_profile_update()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  if public.is_pastor() then
    return new;
  end if;
  if new.id is distinct from old.id then
    raise exception '프로필 아이디는 변경할 수 없습니다' using errcode = '42501';
  end if;
  if new.id != auth.uid() then
    raise exception '다른 사용자의 프로필은 목사님만 수정할 수 있습니다' using errcode = '42501';
  end if;
  if new.role is distinct from old.role then
    raise exception '본인 역할은 변경할 수 없습니다' using errcode = '42501';
  end if;
  if btrim(coalesce(new.grade_group, '')) is distinct from btrim(coalesce(old.grade_group, '')) then
    if btrim(coalesce(old.grade_group, '')) != '' then
      raise exception '이미 배정된 반은 목사님만 변경할 수 있습니다' using errcode = '42501';
    end if;
  end if;
  return new;
end;
$$;

drop trigger if exists guard_profile_update_trg on public.profiles;
create trigger guard_profile_update_trg
  before update on public.profiles
  for each row execute function public.guard_profile_update();

-- 11-5. RLS 정책 재설정 (기존 정책을 지우고 새로 만듭니다 · 반복 실행 안전)

-- profiles: 본인 조회 + 목사님·선생님 전체 조회 / 수정은 본인 또는 목사님만
drop policy if exists "profiles_select" on public.profiles;
create policy "profiles_select" on public.profiles
  for select using (id = auth.uid() or public.is_teacher());

drop policy if exists "profiles_insert_own" on public.profiles;
create policy "profiles_insert_own" on public.profiles
  for insert with check (id = auth.uid() and role = 'student');

drop policy if exists "profiles_update_own" on public.profiles;
create policy "profiles_update_own" on public.profiles
  for update using (id = auth.uid() or public.is_pastor())
  with check (id = auth.uid() or public.is_pastor());

-- students: 목사님 전체 / 선생님은 본인 담당 반 학생만 조회·수정
-- (담당 반이 비었거나 다른 반·미배정 학생은 목사님만 볼 수 있음)
drop policy if exists "students_teacher_all" on public.students;
create policy "students_teacher_all" on public.students
  for all
  using (
    public.is_pastor()
    or (public.is_teacher() and coalesce(btrim(grade_group), '') != '' and btrim(grade_group) = public.my_grade_group())
  )
  with check (
    public.is_pastor()
    or (public.is_teacher() and coalesce(btrim(grade_group), '') != '' and btrim(grade_group) = public.my_grade_group())
  );

-- attendance: 목사님 전체 / 선생님은 담당 반 학생의 출석만 조회·수정
drop policy if exists "attendance_teacher_all" on public.attendance;
create policy "attendance_teacher_all" on public.attendance
  for all
  using (
    public.is_pastor()
    or (public.is_teacher() and public.is_student_in_my_class(student_id))
  )
  with check (
    public.is_pastor()
    or (public.is_teacher() and public.is_student_in_my_class(student_id))
  );

-- prayers: 본인 전체 + 목사님 전체(실명 확인) + 선생님은 같은 반의 '비익명' 기도만
--          (다른 사람의 익명 기도는 아래 get_intercession_prayers() 로만, 마스킹되어 전달)
drop policy if exists "prayers_select" on public.prayers;
create policy "prayers_select" on public.prayers
  for select using (
    owner_id = auth.uid()
    or public.is_pastor()
    or (public.is_teacher() and is_anonymous = false and public.is_same_class(owner_id))
  );

drop policy if exists "prayers_insert_own" on public.prayers;
create policy "prayers_insert_own" on public.prayers
  for insert with check (owner_id = auth.uid());

drop policy if exists "prayers_update_own" on public.prayers;
create policy "prayers_update_own" on public.prayers
  for update
  using (
    owner_id = auth.uid()
    or public.is_pastor()
    or (public.is_teacher() and is_anonymous = false and public.is_same_class(owner_id))
  )
  with check (
    owner_id = auth.uid()
    or public.is_pastor()
    or (public.is_teacher() and is_anonymous = false and public.is_same_class(owner_id))
  );

drop policy if exists "prayers_delete_own" on public.prayers;
create policy "prayers_delete_own" on public.prayers
  for delete using (
    owner_id = auth.uid()
    or public.is_pastor()
    or (public.is_teacher() and is_anonymous = false and public.is_same_class(owner_id))
  );

-- meditations: 본인 / 목사님 전체 / 선생님은 같은 반 학생 것만 조회 (수정·삭제는 본인·목사님)
drop policy if exists "meditations_select" on public.meditations;
create policy "meditations_select" on public.meditations
  for select using (
    owner_id = auth.uid()
    or public.is_pastor()
    or (public.is_teacher() and public.is_same_class(owner_id))
  );

drop policy if exists "meditations_insert_own" on public.meditations;
create policy "meditations_insert_own" on public.meditations
  for insert with check (owner_id = auth.uid());

drop policy if exists "meditations_update_own" on public.meditations;
create policy "meditations_update_own" on public.meditations
  for update using (owner_id = auth.uid() or public.is_pastor())
  with check (owner_id = auth.uid() or public.is_pastor());

drop policy if exists "meditations_delete_own" on public.meditations;
create policy "meditations_delete_own" on public.meditations
  for delete using (owner_id = auth.uid() or public.is_pastor());

-- reading_progress: 본인 / 목사님 전체 / 선생님은 같은 반 학생 것만 조회
drop policy if exists "reading_select" on public.reading_progress;
create policy "reading_select" on public.reading_progress
  for select using (
    owner_id = auth.uid()
    or public.is_pastor()
    or (public.is_teacher() and public.is_same_class(owner_id))
  );

drop policy if exists "reading_insert_own" on public.reading_progress;
create policy "reading_insert_own" on public.reading_progress
  for insert with check (owner_id = auth.uid());

drop policy if exists "reading_delete_own" on public.reading_progress;
create policy "reading_delete_own" on public.reading_progress
  for delete using (owner_id = auth.uid());

-- resolutions: 본인 전체 + 공개(is_public)에 한해 목사님 전체 / 선생님은 같은 반 것만
drop policy if exists "resolutions_select" on public.resolutions;
create policy "resolutions_select" on public.resolutions
  for select using (
    owner_id = auth.uid()
    or (is_public = true and (
      public.is_pastor()
      or (public.is_teacher() and public.is_same_class(owner_id))
    ))
  );

-- 11-6. 중보기도 나눔 RPC (모든 로그인 사용자 공용 · 익명 실명은 목사님만)
--      · is_intercession = true 인 기도제목만 반환
--      · 목사님이 아니면 익명 기도의 author_name 은 '익명', grade_group 은 '' 로 마스킹
--      · owner_id(UUID)는 아예 반환하지 않아 실명 누출 경로를 DB에서 차단
create or replace function public.get_intercession_prayers()
returns table (
  id uuid,
  title text,
  status text,
  answer_note text,
  is_anonymous boolean,
  is_mine boolean,
  author_name text,
  grade_group text,
  created_at timestamptz
)
language sql
security definer
stable
set search_path = public
as $$
  select
    p.id,
    p.title,
    p.status,
    coalesce(p.answer_note, '') as answer_note,
    p.is_anonymous,
    (p.owner_id = auth.uid()) as is_mine,
    case
      when p.is_anonymous and not public.is_pastor() and p.owner_id != auth.uid() then '익명'
      else coalesce(nullif(btrim(pr.display_name), ''), '이름없음')
    end as author_name,
    case
      when p.is_anonymous and not public.is_pastor() and p.owner_id != auth.uid() then ''
      else coalesce(btrim(pr.grade_group), '')
    end as grade_group,
    p.created_at
  from public.prayers p
  join public.profiles pr on pr.id = p.owner_id
  where auth.uid() is not null
    and p.is_intercession = true
  order by p.created_at desc;
$$;

-- 11-7. 실행 권한 (public/anon 차단 · authenticated 만 허용)
revoke all on function public.is_pastor() from public, anon;
grant execute on function public.is_pastor() to authenticated;
revoke all on function public.is_teacher() from public, anon;
grant execute on function public.is_teacher() to authenticated;
revoke all on function public.my_grade_group() from public, anon;
grant execute on function public.my_grade_group() to authenticated;
revoke all on function public.is_same_class(uuid) from public, anon;
grant execute on function public.is_same_class(uuid) to authenticated;
revoke all on function public.is_student_in_my_class(uuid) from public, anon;
grant execute on function public.is_student_in_my_class(uuid) to authenticated;
revoke all on function public.guard_profile_update() from public, anon;
grant execute on function public.guard_profile_update() to authenticated;
revoke all on function public.get_intercession_prayers() from public, anon;
grant execute on function public.get_intercession_prayers() to authenticated;

-- ============================================================
-- 12. 학년별 반 개수 설정 (app_settings) — 목사님이 중1~고3 반 수를 0~10반으로 조절
--     · 공개 설정(개인정보 없음): 로그인 전 회원가입 화면에서도 읽기 가능 (anon select 허용)
--     · 쓰기(insert/update/delete)는 목사님(public.is_pastor())만 가능
--     · 여러 번 실행해도 안전합니다 (멱등 · 이미 저장된 설정은 유지)
-- ============================================================
create table if not exists public.app_settings (
  key text primary key,
  value jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);

alter table public.app_settings enable row level security;

grant select on public.app_settings to anon, authenticated;
revoke insert, update, delete on public.app_settings from anon;
grant insert, update, delete on public.app_settings to authenticated;

drop policy if exists "app_settings_select_all" on public.app_settings;
create policy "app_settings_select_all" on public.app_settings
  for select using (true);

drop policy if exists "app_settings_pastor_insert" on public.app_settings;
create policy "app_settings_pastor_insert" on public.app_settings
  for insert with check (public.is_pastor());

drop policy if exists "app_settings_pastor_update" on public.app_settings;
create policy "app_settings_pastor_update" on public.app_settings
  for update using (public.is_pastor()) with check (public.is_pastor());

drop policy if exists "app_settings_pastor_delete" on public.app_settings;
create policy "app_settings_pastor_delete" on public.app_settings
  for delete using (public.is_pastor());

insert into public.app_settings (key, value)
values ('class_counts', '{"중1":3,"중2":3,"중3":3,"고1":3,"고2":3,"고3":3}'::jsonb)
on conflict (key) do nothing;
