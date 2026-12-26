# PgPocket LAN Examination Server

A zero-config local network (LAN) digital examination server that uses **PgPocket** as its realtime PostgreSQL database.

## Zero-Config Startup

Just run:
```powershell
cd local-test-app
npm start
```

On startup, `server.js` automatically:
1. Starts a dedicated local PgPocket instance (`http://127.0.0.1:8095`, `exam_pg_data/`, Postgres port `5435`) using `..\pgpocket\dist\pgpocket.exe` (or connects to `PGPOCKET_URL` if set).
2. Creates the `exams`, `exam_questions`, and `exam_submissions` collections in PgPocket and seeds an initial exam if none exists.
3. Prints your **LAN Student URLs** (`http://<your-local-ip>:3000/student.html`) and proxies `/api/*` + `/api/realtime` SSE for all connected LAN devices.

Open `http://127.0.0.1:3000/proctor.html` to add questions and click **Broadcast Exam (Live)**—no manual UI setup or login required.
