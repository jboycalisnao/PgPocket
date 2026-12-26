# Why PgPocket Exists: Replacing Legacy PHP + MySQL Local Stacks with PostgreSQL

## The Problem with Traditional Local Deployments

For decades, deploying a local network (LAN) application—such as a classroom examination server, a clinic or barangay management system, a local point-of-sale, or an internal office tool—meant reaching for **PHP + MySQL/MariaDB** bundles like XAMPP or WAMP.

That stack remained dominant not because PHP + MySQL was ideal, but because it was easy to drop onto a Windows PC and expose over a local IP address. In practice, it comes with heavy trade-offs:
- **Multi-service fragility**: Managing separate Apache/Nginx, PHP runtime, and MySQL services.
- **No built-in realtime**: Polling the database repeatedly instead of streaming live updates to connected LAN clients.
- **Boilerplate everywhere**: Rewriting authentication, CRUD endpoints, file uploads, and admin dashboards for every local project.

## The PgPocket Approach

**PgPocket** brings a modern, single-executable Backend-as-a-Service (BaaS) to **PostgreSQL**—designed specifically so local and LAN deployments are as simple as running one binary (`pgpocket.exe serve`) while keeping the full power of PostgreSQL:

| Capability | Legacy PHP + MySQL (XAMPP/WAMP) | PgPocket |
| :--- | :--- | :--- |
| **Deployment** | Apache + PHP + MySQL installers & config | **Single executable** (`pgpocket.exe`) with optional embedded PostgreSQL |
| **Database Engine** | MySQL / MariaDB | **PostgreSQL** (`uuid`, `jsonb`, `timestamptz`, `double precision`, relations) |
| **API & Auth** | Hand-written PHP endpoints & sessions | Built-in **REST API**, **Argon2** password hashing, and **JWT** auth |
| **Realtime Updates** | Manual polling / extra WebSocket server | Native **Server-Sent Events** (`/api/realtime`) out of the box |
| **Administration** | Separate phpMyAdmin setup | Embedded **Admin UI** (`/_/`) with schema viewer, SQL console, logs & backups |

## Ideal Local & LAN Use Cases

- **LAN Examination & Quiz Servers**: Broadcast exams over a local Wi-Fi/LAN IP and receive student submissions in real time via `/api/realtime` (see [`local-test-app/`](./local-test-app)).
- **School, Clinic & Office Intranets**: Run on a single host machine with zero external cloud dependencies or internet access required.
- **Offline-First Kiosks & Edge Tools**: Ship one self-contained directory (`pgpocket.exe` + `pg_data/`) that starts immediately and scales up to external PostgreSQL (`--database-url`) whenever you are ready to move to the cloud.
