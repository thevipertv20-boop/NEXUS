-- =====================================================================
-- NEXUS – Migration 001: Benutzerverwaltung (Profile)
-- ---------------------------------------------------------------------
-- Inhalt:
--   1. Enum public.user_status (Online-Status)
--   2. Tabelle public.profiles (1:1 zu auth.users)
--   3. Trigger: updated_at setzen, id/created_at schützen
--   4. Automatische Profilerstellung bei der Registrierung
--      (atomar per INSERT … ON CONFLICT, sicher bei gleichzeitigen
--      Registrierungen mit identischem Benutzernamen)
--   5. Row Level Security
--   6. Rechte für anon, authenticated und PUBLIC
--
-- Transaktion:
--   Diese Datei enthält bewusst KEIN eigenes BEGIN/COMMIT.
--   Der Supabase-Migrations-Runner (supabase db push / db reset)
--   führt jede Migrationsdatei als eine Transaktion aus. Ein eigenes
--   COMMIT würde diesen Wrapper aufbrechen und bei Fehlern
--   Teiländerungen hinterlassen. Alle Anweisungen hier sind
--   transaktionsfähig (kein CREATE INDEX CONCURRENTLY, kein
--   ALTER TYPE … ADD VALUE), sodass die Migration vollständig
--   oder gar nicht angewendet wird.
--   Manuell (psql):  psql --single-transaction -v ON_ERROR_STOP=1 -f <datei>
-- =====================================================================


-- ---------------------------------------------------------------------
-- 1. Online-Status
-- ---------------------------------------------------------------------
create type public.user_status as enum ('online', 'idle', 'dnd', 'offline');

comment on type public.user_status is
  'Online-Status: online, idle (abwesend), dnd (nicht stören), offline. '
  'Phase 1: wird vom Benutzer manuell gesetzt. '
  'Geplant: Ergänzung durch Supabase Realtime Presence für die automatische Erkennung.';


-- ---------------------------------------------------------------------
-- 2. Tabelle profiles
-- ---------------------------------------------------------------------
create table public.profiles (
  id            uuid               primary key
                                   references auth.users (id) on delete cascade,
  username      text               not null,
  display_name  text               not null,
  avatar_url    text,
  bio           text,
  status        public.user_status not null default 'offline',
  created_at    timestamptz        not null default now(),
  updated_at    timestamptz        not null default now(),

  -- Benutzername: 3–24 Zeichen, nur Kleinbuchstaben, Ziffern und Unterstrich
  constraint profiles_username_format
    check (username ~ '^[a-z0-9_]{3,24}$'),

  -- Anzeigename: 1–50 Zeichen, nicht nur Leerzeichen
  constraint profiles_display_name_length
    check (char_length(btrim(display_name)) between 1 and 50),

  -- Profilbild: nur HTTPS-URLs, maximal 2048 Zeichen
  constraint profiles_avatar_url_format
    check (avatar_url is null
           or (avatar_url ~ '^https://' and char_length(avatar_url) <= 2048)),

  -- Profilbeschreibung: maximal 500 Zeichen
  constraint profiles_bio_length
    check (bio is null or char_length(bio) <= 500)
);

-- Eindeutiger Benutzername; zugleich Konfliktziel für ON CONFLICT (username)
create unique index profiles_username_key on public.profiles (username);

comment on table  public.profiles              is 'Profil je Supabase-Auth-Benutzer (1:1 zu auth.users).';
comment on column public.profiles.id           is 'Benutzer-ID, identisch mit auth.users.id.';
comment on column public.profiles.username     is 'Eindeutiger Benutzername (a–z, 0–9, _; 3–24 Zeichen).';
comment on column public.profiles.display_name is 'Frei wählbarer Anzeigename (1–50 Zeichen).';
comment on column public.profiles.avatar_url   is 'HTTPS-URL des Profilbilds.';
comment on column public.profiles.bio          is 'Profilbeschreibung (max. 500 Zeichen).';
comment on column public.profiles.status       is
  'Online-Status. Phase 1: manuell durch den Benutzer gesetzt (Standard: offline). '
  'Später: automatische Ergänzung über Supabase Realtime Presence '
  '(z. B. Abgleich der Presence-Daten mit dieser Spalte).';


-- ---------------------------------------------------------------------
-- 3. updated_at automatisch setzen und unveränderliche Spalten schützen
-- ---------------------------------------------------------------------
create function public.profiles_before_update()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if new.id is distinct from old.id then
    raise exception 'Die Benutzer-ID kann nicht geändert werden.'
      using errcode = '42501';
  end if;
  if new.created_at is distinct from old.created_at then
    raise exception 'Das Erstellungsdatum kann nicht geändert werden.'
      using errcode = '42501';
  end if;

  new.updated_at := now();
  return new;
end;
$$;

create trigger profiles_before_update
  before update on public.profiles
  for each row execute function public.profiles_before_update();


-- ---------------------------------------------------------------------
-- 4. Automatische Profilerstellung bei der Registrierung
--
--    Liest optional raw_user_meta_data: username, display_name,
--    full_name, avatar_url. Ungültige Werte werden bereinigt.
--
--    Race-Condition-Schutz:
--    Statt "erst prüfen, dann einfügen" wird jeder Kandidat atomar mit
--    INSERT … ON CONFLICT (username) DO NOTHING eingefügt. Registrieren
--    sich zwei Personen gleichzeitig mit demselben Namen, wartet die
--    zweite Transaktion auf den Unique-Index, erkennt danach den
--    Konflikt (keine Zeile eingefügt) und versucht den nächsten
--    Kandidaten. Ablauf:
--      Versuch 1      : Wunschname
--      Versuch 2 – 20 : Wunschname (gekürzt) + "_" + 6 Zufalls-Hex
--      Versuch 21     : "u_" + 22 Hex-Zeichen der Benutzer-ID
--    Erst wenn alle Versuche scheitern, wird mit Fehler abgebrochen.
-- ---------------------------------------------------------------------
create function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  meta          jsonb := coalesce(new.raw_user_meta_data, '{}'::jsonb);
  max_attempts  constant int := 21;
  base_username text;
  candidate     text;
  v_display     text;
  v_avatar      text;
  inserted      int;
begin
  -- Wunsch-Benutzername bereinigen (nur a–z, 0–9, _; max. 24 Zeichen)
  base_username := left(
    regexp_replace(lower(coalesce(meta ->> 'username', '')), '[^a-z0-9_]', '', 'g'),
    24
  );
  if char_length(base_username) < 3 then
    base_username := 'user_' || left(replace(new.id::text, '-', ''), 12);
  end if;

  -- Anzeigename (ohne Fallback; der Fallback ist der finale Benutzername)
  v_display := left(btrim(coalesce(
                 nullif(btrim(meta ->> 'display_name'), ''),
                 nullif(btrim(meta ->> 'full_name'), ''))), 50);

  -- Profilbild nur übernehmen, wenn es eine gültige HTTPS-URL ist
  v_avatar := meta ->> 'avatar_url';
  if v_avatar is null or v_avatar !~ '^https://' or char_length(v_avatar) > 2048 then
    v_avatar := null;
  end if;

  for attempt in 1 .. max_attempts loop
    candidate := case
      when attempt = 1 then base_username
      when attempt < max_attempts then
        left(base_username, 17) || '_' || left(md5(gen_random_uuid()::text), 6)
      else
        'u_' || left(replace(new.id::text, '-', ''), 22)
    end;

    insert into public.profiles (id, username, display_name, avatar_url)
    values (new.id, candidate, coalesce(v_display, candidate), v_avatar)
    on conflict (username) do nothing;

    get diagnostics inserted = row_count;
    if inserted = 1 then
      return new;
    end if;
  end loop;

  raise exception 'Für Benutzer % konnte kein eindeutiger Benutzername erzeugt werden.', new.id
    using errcode = '23505';
end;
$$;

comment on function public.handle_new_user() is
  'Legt nach der Registrierung (insert in auth.users) automatisch ein Profil an. '
  'Benutzernamen-Konflikte werden atomar per INSERT … ON CONFLICT mit Wiederholung gelöst.';

create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();


-- ---------------------------------------------------------------------
-- 5. Row Level Security
-- ---------------------------------------------------------------------
alter table public.profiles enable row level security;

-- Lesen: nur angemeldete Benutzer
create policy "Profile sind für angemeldete Benutzer sichtbar"
  on public.profiles
  for select
  to authenticated
  using (true);

-- Ändern: ausschließlich das eigene Profil (auch nach der Änderung)
create policy "Benutzer dürfen nur ihr eigenes Profil ändern"
  on public.profiles
  for update
  to authenticated
  using ((select auth.uid()) = id)
  with check ((select auth.uid()) = id);

-- Bewusst KEINE Insert- und Delete-Policy:
--   * Profile entstehen nur über den Trigger handle_new_user (security definer).
--   * Profile werden per "on delete cascade" mit dem Auth-Konto gelöscht.


-- ---------------------------------------------------------------------
-- 6. Rechte (Defense in Depth, zusätzlich zu RLS)
-- ---------------------------------------------------------------------
-- Tabelle: Supabase vergibt in public per Default-Privilegien alle Rechte
-- an anon und authenticated; PUBLIC wird zur Sicherheit ebenfalls entzogen.
revoke all on table public.profiles from public, anon, authenticated;

grant select on table public.profiles to authenticated;
grant update (username, display_name, avatar_url, bio, status)
  on table public.profiles to authenticated;

-- Funktionen: PostgreSQL vergibt EXECUTE standardmäßig an PUBLIC,
-- Supabase zusätzlich an anon und authenticated. Trigger-Funktionen
-- sollen nie direkt (z. B. per RPC) aufrufbar sein.
revoke all on function public.handle_new_user()        from public, anon, authenticated;
revoke all on function public.profiles_before_update() from public, anon, authenticated;

-- Enum: PUBLIC behält USAGE (Standard). Das erlaubt nur, den Typ zu
-- verwenden, und gibt keinen Zugriff auf Daten.
