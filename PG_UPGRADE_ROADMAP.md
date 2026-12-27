# Embedded PostgreSQL Seamless Upgrade Roadmap (Agent Guide)

This document defines the exact implementation plan for upgrading embedded PostgreSQL in **PgPocket** seamlessly across both **minor** (`16.6-1` → `16.8-1`) and **major** (`16` → `17`) releases without manual user intervention or data loss.

---

## Scope & Target Files

| File | Role |
| :--- | :--- |
| [`pgpocket/build-kit.ps1`](./pgpocket/build-kit.ps1) | Downloads, strips, and packages PostgreSQL binaries into `vendor/pgsql.zip` |
| [`pgpocket/src/pg_embedded.rs`](./pgpocket/src/pg_embedded.rs) | Extracts runtime, initializes `pg_data/db/`, starts/stops Postgres |

---

## Non-Negotiable Safety Invariants

1. **Never overwrite or delete `pg_data/db/` before a new cluster is verified.**
2. **Never modify `runtime/` or `db/` while `pg_data/db/postmaster.pid` is active** (stop cleanly via `pg_ctl stop -m fast` first, or abort if an external process holds the lock).
3. **Always preserve `pg_data/db_backup_v<old_major>/`** after a major upgrade so an operator can roll back.
4. **External `--database-url` mode must remain completely untouched** (`pg_embedded.rs` is only invoked when `DATABASE_URL` is omitted).

---

## Phase 1: Packaging & Version Stamp (`pgpocket/build-kit.ps1`)

1. **Include migration binaries in `$KeepExes`**:
   - Add `pg_dump.exe`, `pg_dumpall.exe`, `psql.exe`, and `pg_upgrade.exe` alongside `postgres.exe`, `initdb.exe`, `pg_ctl.exe`, `createdb.exe`, and `pg_isready.exe`.
2. **Embed a version file in `pgsql-min`**:
   - Write `$PgVersion` (e.g., `16.6-1`) to `Join-Path $MinimalDir "PG_RUNTIME_VERSION"` before `Compress-Archive` creates `vendor/pgsql.zip`.
   - Result: every `pgpocket.exe` built with `--features bundled-pg` knows its exact bundled PostgreSQL version from `BUNDLED_PG_ZIP`.

---

## Phase 2: Automatic Minor-Version Runtime Refresh (`pgpocket/src/pg_embedded.rs`)

1. **Read bundled version**:
   - Extract `PG_RUNTIME_VERSION` from `BUNDLED_PG_ZIP` in memory (using `zip::ZipArchive::by_name("PG_RUNTIME_VERSION")`).
2. **Compare with installed runtime**:
   - Read `pg_data/runtime/PG_RUNTIME_VERSION`.
   - If `runtime/bin/postgres.exe` is missing **or** `runtime/PG_RUNTIME_VERSION` differs from the bundled version:
     1. Ensure Postgres is stopped (`postmaster.pid` not running).
     2. Rename `pg_data/runtime/` → `pg_data/runtime_old/` (if `runtime/` exists).
     3. Extract `BUNDLED_PG_ZIP` into `pg_data/runtime/`.
     4. Keep `runtime_old/` until Phase 3 confirms whether a major-version migration is needed.
     5. If no major-version migration is needed, remove `runtime_old/`.

---

## Phase 3: Automatic Major-Version Cluster Migration (`pgpocket/src/pg_embedded.rs`)

1. **Detect major version mismatch**:
   - Read `pg_data/db/PG_VERSION` (trimmed integer string, e.g., `"16"`).
   - Parse major version from `PG_RUNTIME_VERSION` (substring before first `.`, e.g., `"17"` from `"17.2-1"`).
   - If `db_major == runtime_major`: skip migration and start normally.
2. **Execute migration (`db_major != runtime_major`)**:
   - Precondition: `pg_data/runtime_old/bin/postgres.exe` must exist (preserved from Phase 2).
   - **Step A — Dump old cluster**:
     1. Start old Postgres from `runtime_old/bin/pg_ctl` against `pg_data/db/` on a temporary local port (e.g., `port + 100` or an ephemeral free port).
     2. Run `runtime_old/bin/pg_dumpall -h 127.0.0.1 -p <temp_port> -U postgres -f <data_dir>/upgrade_dump.sql`.
     3. Stop old Postgres with `runtime_old/bin/pg_ctl -D <db_dir> stop -m fast`.
   - **Step B — Initialize & restore into `db_new/`**:
     1. Remove any stale `pg_data/db_new/` and run `runtime/bin/initdb` on `pg_data/db_new/` (`-U postgres -A trust --encoding=UTF8 --no-locale`).
     2. Start new Postgres from `runtime/bin/pg_ctl` against `pg_data/db_new/` on `<temp_port>`.
     3. Run `runtime/bin/psql -h 127.0.0.1 -p <temp_port> -U postgres -f <data_dir>/upgrade_dump.sql`.
     4. Stop new Postgres with `runtime/bin/pg_ctl -D <db_new_dir> stop -m fast`.
   - **Step C — Atomic swap & cleanup**:
     1. Rename `pg_data/db/` → `pg_data/db_backup_v<db_major>/`.
     2. Rename `pg_data/db_new/` → `pg_data/db/`.
     3. Remove `pg_data/upgrade_dump.sql` and `pg_data/runtime_old/`.
   - **Rollback on any failure in Steps A–B**:
     - Stop any temporary Postgres process, leave `pg_data/db/` untouched, restore `runtime_old/` → `runtime/` if needed, delete `db_new/`, and exit with a clear error message.

---

## Phase 4: Verification Checklist for Agents

Before marking this work complete, an agent must verify:
- [ ] **Unit tests in `pgpocket/src/pg_embedded.rs`**:
  - `parse_major_version("16.6-1") == Some("16")`
  - `parse_major_version("17.0-1") == Some("17")`
  - `needs_runtime_refresh` returns `true` on version mismatch and `false` on exact match.
  - `needs_major_migration` returns `false` for `16.6-1` → `16.8-1` and `true` for `16.8-1` → `17.0-1`.
- [ ] `cargo test` passes in `pgpocket/`.
- [ ] `.\build-kit.ps1` succeeds and `dist/pgpocket.exe` contains `PG_RUNTIME_VERSION`, `pg_dumpall.exe`, and `psql.exe`.
- [ ] Smoke test: start `pgpocket.exe`, create a test record, rebuild with a bumped `-PgVersion`, restart against the same `pg_data/`, and confirm existing records remain intact.
