# Contributing to PgPocket

Thank you for your interest in contributing to PgPocket!

## Prerequisites

- **Rust** (stable toolchain, 2024 edition support) for `pgpocket/`
- **PostgreSQL** (local or Docker) for running `pgpocket` against `--database-url` during development
- **Node.js** (v18+ recommended) for `pgpocket-cloud/`

## Local Development

1. Fork the repository and create a branch from `main`.
2. Copy the example environment files where needed (`pgpocket/.env.example`, `pgpocket-cloud/.env.example`).
3. Verify your changes before opening a pull request:
   - In `pgpocket/`: run `cargo check` and `cargo test`
   - In `pgpocket-cloud/`: run `node --check index.js`
4. Keep pull requests focused, avoid committing `.env` files, logs, or `pg_data/` / `cloud_data/` runtime directories.
