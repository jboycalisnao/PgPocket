# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in PgPocket or PgPocket Cloud, please **do not open a public GitHub issue** with exploit details.

Instead, report it privately to the repository maintainers (for example, via GitHub Private Vulnerability Reporting) with:

- A description of the issue and affected component (`pgpocket` or `pgpocket-cloud`)
- Steps to reproduce or a minimal proof of concept
- Any suggested remediation

## Production Deployment Reminders

- Always set a strong, unique `PGPOCKET_JWT_SECRET` before exposing `pgpocket` to the network.
- Seed an initial superuser (`PGPOCKET_ADMIN_EMAIL` / `PGPOCKET_ADMIN_PASSWORD` or `pgpocket superuser upsert`) before making an instance publicly reachable.
