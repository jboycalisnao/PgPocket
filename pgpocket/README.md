# PgPocket

A PocketBase-inspired single-executable backend powered by **PostgreSQL**, written in Rust.

## Features
- **Single Self-Contained Kit**: Supports embedded/portable PostgreSQL (`pg_data/`) with zero prior Postgres installation, or connecting to an external `--database-url`.
- **Lightweight Binary**: Size-optimized release profile (`opt-level = "z"`, LTO, stripped symbols).
- **PostgreSQL Engine**: Dynamic collections backed by real PostgreSQL tables (`uuid` primary keys, `timestamptz` timestamps, `text`, `double precision`, `boolean`, `jsonb`).
- **REST API**: `/api/collections/:name/records` with pagination, sorting, and full CRUD.
- **Realtime SSE**: `/api/realtime` streams `create`, `update`, and `delete` events over Server-Sent Events.
- **Superuser Auth**: Argon2id password hashing + JWT authentication with embedded Admin UI at `/_/`.

## Building the All-in-One Self-Contained Executable (`pgpocket.exe`)

Run the packager script to download/strip a minimal PostgreSQL runtime and embed it inside a single `dist/pgpocket.exe`:
```powershell
.\build-kit.ps1
```
Then run it anywhere with zero setup:
```powershell
.\dist\pgpocket.exe serve
```
PgPocket will automatically extract its minimal Postgres runtime to `./pg_data/runtime/`, initialize `./pg_data/db/`, start Postgres on `127.0.0.1:5433`, and open the Admin UI at `http://127.0.0.1:8090/_/`.

## Or Connect to an External PostgreSQL Server
```powershell
.\target\release\pgpocket.exe serve --http 127.0.0.1:8090 --database-url postgres://postgres:postgres@localhost:5432/pgpocket
```
