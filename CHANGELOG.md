# Changelog

All notable changes to **PgPocket** and **`pgpocket-js`** are documented in this file.

## [v0.1.2] — Early Access (Unified Release)

### Added
- **Static SPA Serving (`--public-dir` / `PGPOCKET_PUBLIC_DIR`)**: Serve built SPAs directly at `/` with `index.html` fallback alongside `/api/*` and `/_/*`.
- **`getFullList()` in `pgpocket-js`**: Automatically paginates `getList()` across all pages.
- **Release Workflow**: Made macOS builds non-blocking (`build-macos` with `continue-on-error: true`) so Windows and Linux releases publish reliably.

## [v0.1.1] — Early Access (Unified Release)

### Added
- **Core PostgreSQL BaaS (`pgpocket`)**: Embedded/external PostgreSQL support, collections (`base`, `auth`, `view`), relations, `@request.auth` / `@request.body` API rules, Batch API, and Realtime SSE.
- **Admin UI (`/_/`)**:
  - Collections table with inline image/file previews, search/filter, loading skeleton, and preserved sidebar scroll.
  - Collection drawer with Fields, API rules, Auth Options (`Identity/Password`, `OAuth2`, `login_alert`, mail template previews), and preserved modal scroll.
  - Schema Overview free-pan/zoom canvas with Auto Arrange and `Copy SQL`.
  - PostgreSQL Console with execution history modal.
  - Logs view with 24-hour stepped-area activity chart, search & method/status filters, and PocketBase-style Log details drawer (`log_id`, `auth`, `referer`, `remoteIP`, `userIP`, `userAgent`, and JSON download).
  - Settings for Application, Mail (SMTP via `lettre`), Files Storage (local & S3/R2), `.zip` Backups & Restore (local & S3/R2), Dynamic Crons (`sql` & `webhook` without rebuilding + built-in UTC scheduler), Secret API Keys (`pgp_sk_...`), and OAuth2 Providers (Google, GitHub, Discord, Custom).
- **Static SPA Serving (`--public-dir`)**: Serve built SPAs at `/` with `index.html` fallback alongside `/api/*` and `/_/*`.
- **Official JS/TS SDK (`pgpocket` on npm)**: `getList()`, `getFullList()`, `getOne()`, `create()`, `update()`, `delete()`, auth helpers, `apiKey`, `authRevoke`, OAuth2 helpers, and multiplexed SSE `subscribe([...])`.
- **Documentation (`pgpocket/homepage/docs/`)**: 21-page documentation site with top-navbar search (`Ctrl+K`), agent onboarding prompt copy, and `llms-full.txt`.
