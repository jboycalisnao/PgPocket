# PgPocket Cloud

A **PocketHost**-inspired (`pockethost/pockethost`) multi-tenant, multi-instance orchestrator and edge reverse proxy for **PgPocket**, runnable natively on a VPS without Docker.

## Architecture
- **Mothership Control Plane**: Manages tenant instance registry (`cloud_data/registry.json`), provisioning, idle hibernation, and metrics.
- **Edge Reverse Proxy**: Routes `<slug>.localhost:9000` (or `<slug>.yourdomain.com`) to each tenant's isolated `pgpocket` instance.
- **Just-in-Time Wake & Hibernation**: Sleeping instances wake up automatically on the first incoming HTTP request and hibernate after configurable inactivity.

## Quick Start
```bash
cd pgpocket-cloud
npm start
```
Open the Cloud Dashboard at `http://localhost:9000`.
