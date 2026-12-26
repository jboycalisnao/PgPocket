<p align="center">
  <img src="./pgpocket/homepage/assets/logo.svg" alt="PgPocket Logo" width="72" height="72" />
</p>

<h1 align="center">PgPocket</h1>

<p align="center">
  A PocketBase-inspired single-executable backend powered by <strong>PostgreSQL</strong>, written in Rust — built to replace legacy PHP + MySQL local server stacks for LAN and self-hosted deployments.
</p>

---

## Why PgPocket?

For years, local network and intranet deployments (such as LAN examination servers, school systems, clinic/office tools, and offline-first apps) have been dominated by **PHP + MySQL** bundles (XAMPP/WAMP). **PgPocket** replaces that entire stack with a **single self-contained executable** powered by **PostgreSQL**—bringing zero-install Postgres, a REST API, Argon2 + JWT auth, realtime SSE (`/api/realtime`), and an embedded Admin UI into one binary.

Read more in [VISION.md](./VISION.md).

---

## Repository Structure

| Directory | Description |
| :--- | :--- |
| [`pgpocket/`](./pgpocket) | Core Rust backend (`axum` + `sqlx` + embedded/external PostgreSQL) with an embedded Admin UI at `/_/`. |
| [`pgpocket-cloud/`](./pgpocket-cloud) | Zero-dependency Node.js multi-tenant orchestrator and reverse proxy for hosting isolated PgPocket instances. |
| [`pgpocket/homepage/`](./pgpocket/homepage) | Static project homepage, interactive mascot, Admin UI tour, and free-use [`branding.html`](./pgpocket/homepage/branding.html) media kit. |
| [`local-test-app/`](./local-test-app) | Example LAN examination server using PgPocket as its realtime local database. |

---

## Admin UI Preview

![PgPocket Admin UI](./pgpocket/homepage/assets/screenshots/admin-collections.png)

---

## Features

- **Single-Executable Backend**: Compiles to a lightweight Rust binary with an embedded Admin UI (`/_/`).
- **Embedded or External PostgreSQL**: Runs zero-setup with a local PostgreSQL runtime (`./pg_data`) or connects to any external PostgreSQL server via `--database-url` / `DATABASE_URL`.
- **Dynamic Collections**: Create and alter `base`, `auth`, and `view` collections backed by native PostgreSQL tables (`uuid`, `text`, `double precision`, `boolean`, `timestamptz`, `jsonb`, `relation`, `file`).
- **REST API & Batch Endpoint**: Paginated CRUD at `/api/collections/{name}/records` and multi-request execution at `/api/batch`.
- **Realtime SSE**: Stream `create`, `update`, and `delete` events over Server-Sent Events at `/api/realtime`.
- **Auth, Files & SQL Console**: Argon2 password hashing, HS256 JWT tokens, file uploads/serving (`/api/files`), JSON backups (`/api/backups`), request logs (`/api/logs`), and an in-browser SQL console (`/api/sql`).

---

## Quick Start (`pgpocket`)

### 1. Run with an External PostgreSQL Server

```bash
cd pgpocket
cp .env.example .env
cargo run -- serve --http 127.0.0.1:8090 --database-url postgres://postgres:postgres@localhost:5432/pgpocket
```

### 2. Build Self-Contained Windows Kit (Embedded PostgreSQL)

```powershell
cd pgpocket
.\build-kit.ps1
.\dist\pgpocket.exe serve
```

Then open the Admin UI at `http://127.0.0.1:8090/_/`.

### Create or Update a Superuser

```bash
pgpocket superuser upsert admin@example.com your-strong-password
```

---

## Quick Start (`pgpocket-cloud`)

```bash
cd pgpocket-cloud
cp .env.example .env
npm start
```

Open the Cloud Dashboard at `http://localhost:9000`.

---

## Core REST Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Health check and admin initialization status |
| `POST` | `/api/admins/auth-with-password` | Authenticate a superuser and issue a JWT |
| `GET / POST` | `/api/collections/{name}/records` | List paginated records or create a record |
| `GET / PATCH / DELETE` | `/api/collections/{name}/records/{id}` | Fetch, update, or delete a record by UUID |
| `GET` | `/api/realtime` | Server-Sent Events stream for record changes |
| `POST` | `/api/batch` | Execute batched API requests |

---

## Contributing & Security

- Read [CONTRIBUTING.md](./CONTRIBUTING.md) for development setup and pull request guidelines.
- Read [SECURITY.md](./SECURITY.md) for responsible vulnerability reporting.
- Brand assets in [`pgpocket/homepage/branding.html`](./pgpocket/homepage/branding.html) are free to use for community projects and documentation.

---

## License

PgPocket is open-source software licensed under the [MIT License](./LICENSE).
