# Projects You Can Build with PgPocket (and How to Maximize It)

PgPocket combines the single-executable developer experience of PocketBase with **PostgreSQL** as the database engine. Below are the types of projects where PgPocket shines, along with practical instructions to get the most out of it.

---

## Ideal Projects for PgPocket

### 1. Local & LAN Applications (Replacing Legacy PHP + MySQL)
- **Examples**: Classroom examination servers (see [`local-test-app/`](./local-test-app)), school/clinic/barangay management systems, local kiosks, and office intranet tools.
- **Why PgPocket fits**: Runs from a single executable (`pgpocket.exe serve`) with optional embedded PostgreSQL (`./pg_data/`), zero separate Apache/PHP/MySQL installers, and built-in realtime updates over `/api/realtime`.

### 2. MVPs, Indie SaaS & Rapid Prototypes
- **Examples**: SaaS dashboards, waitlists, booking apps, lightweight marketplaces, and hackathon builds.
- **Why PgPocket fits**: Dynamic collections, Argon2 + JWT auth (`/api/collections/users/auth-with-password`), file uploads (`/api/files`), and an embedded Admin UI (`/_/`) let you ship without writing CRUD boilerplate.

### 3. Internal Business Tools & Back-Office Dashboards
- **Examples**: Inventory trackers, approval queues, lightweight CRMs, and asset registries.
- **Why PgPocket fits**: Non-technical operators can inspect records and run exports in the Admin UI (`/_/`), while developers can query the same PostgreSQL tables directly using the built-in **SQL Console** or external BI tools.

### 4. Mobile & Desktop App Backends
- **Examples**: Flutter, React Native, Tauri, or Electron apps needing sync, user accounts, and file storage.
- **Why PgPocket fits**: Simple REST JSON endpoints (`/api/collections/{name}/records`), CORS enabled out of the box, and Server-Sent Events (`/api/realtime`) for live UI updates.

### 5. Multi-Tenant Micro-Backends
- **Examples**: Hosting separate isolated backends per customer, classroom, or client project.
- **Why PgPocket fits**: Pair `pgpocket` with [`pgpocket-cloud/`](./pgpocket-cloud) to orchestrate isolated tenant processes and per-tenant PostgreSQL databases on a single VPS.

---

## How to Maximize PgPocket

### 1. Enforce Row-Level Permissions with `@request.auth` Rules
Configure `list_rule`, `view_rule`, `create_rule`, `update_rule`, and `delete_rule` on each collection instead of leaving rules open:
- **Public read**: `""` (empty string)
- **Admin only**: `null`
- **Logged-in users only**: `@request.auth.id != ""`
- **Owner-only access**: `@request.auth.id = author`
- **Combined checks**: `@request.auth.verified = true && published = true`

### 2. Use Realtime SSE Instead of Polling
Subscribe to `/api/realtime` with `EventSource` to react immediately to `create`, `update`, and `delete` events:
```js
const es = new EventSource('/api/realtime');
es.addEventListener('pgpocket', (event) => {
  const { action, collection, record } = JSON.parse(event.data);
  console.log(action, collection, record);
});
```

### 3. Start Embedded, Scale to External PostgreSQL
Develop or deploy on a LAN using embedded PostgreSQL (`./pg_data/`), then switch to an external/managed PostgreSQL server (Neon, Fly Postgres, RDS, or a dedicated Postgres instance) with zero code changes:
```bash
pgpocket serve --http 0.0.0.0:8090 --database-url postgres://user:pass@host:5432/pgpocket
```

### 4. Use Native PostgreSQL Types & Batching
- Store structured payloads in **`json`** (`jsonb`) columns, link collections with **`relation`** (`uuid`) fields, and inspect relationships visually in **Schema Overview** (exportable as SQL, SVG, or PNG).
- Combine multiple writes into a single HTTP call using `POST /api/batch` to reduce round-trips on mobile or LAN clients.

### 5. Configure via `.env` / `pgpocket.env` & Harden for Production
- Place a `.env` or `pgpocket.env` file in the working directory (see [`pgpocket/.env.example`](./pgpocket/.env.example)).
- Always set a strong **`PGPOCKET_JWT_SECRET`** before exposing PgPocket to a network.
- Seed an initial superuser on boot via `PGPOCKET_ADMIN_EMAIL` and `PGPOCKET_ADMIN_PASSWORD` (or `pgpocket superuser upsert`).
- Run behind HTTPS (Caddy, Nginx, or Cloudflare Tunnel) when serving over the public internet.
