# Deployment
Backend (Railway): root install, `npm run build`, start `node apps/api/dist/index.js`, set PORT, JWT_SECRET, DATABASE_URL (Railway PostgreSQL + `npx prisma migrate deploy`), SERV_API_KEY, REPPO_API_KEY, CORS_ORIGIN.
Frontend (Vercel or Railway): build `apps/web`, set VITE_API_URL to the API origin (or same-origin proxy).
Verify after deploy: GET /health, register, run the Live Monitoring demo, Integrations → Test connection for both providers.

## When the API shows "Crashed" (database unreachable)
Symptoms in Railway deploy logs: `P1001: Can't reach database server at postgres.railway.internal:5432` or `P2024: Timed out fetching a new connection from the connection pool`.

What the app does about it now:
- `scripts/start.mjs` (the Railway start command) waits for Postgres, retrying `prisma migrate deploy` every 5 seconds (up to `DB_WAIT_RETRIES`, default 60), then starts the API. The service no longer burns its restarts while the database is down.
- `railway.json` uses restart policy `ALWAYS`, so Railway keeps restarting the service until the database is back. A fixed retry limit used to leave it stuck on "Crashed" even after Postgres recovered.
- The Reppo polling worker is guarded: a database error is logged and retried on the next tick, never fatal, and ticks never overlap.
- The connection pool defaults to 10 connections with a 30 second wait (`DB_POOL_SIZE`, `DB_POOL_TIMEOUT`, or set `connection_limit` / `pool_timeout` in `DATABASE_URL`).

If it is still down, the database is the problem, not the API. In Railway open the Postgres service and check: its status, its own deploy logs, volume usage under Metrics, and the project's Usage / billing page (services stop when plan credits run out). Then redeploy the API service. `DATABASE_URL` must still point at the existing Postgres service.

## "database": "json-fallback" on /health means data is NOT being saved
`/health` shows `"database": "postgresql"` when the API is connected to Postgres. `"json-fallback"` means it is writing to a file on the server's temporary disk, which is wiped on every redeploy or restart.

In production the API now refuses to start in that state (it logs `FATAL: DATABASE_URL is not set` or `FATAL: PostgreSQL is unreachable` and exits; Railway keeps restarting it). Fix: on the **API service** (not the Postgres service) set `DATABASE_URL=${{Postgres.DATABASE_URL}}`, where `Postgres` is the name of your database service. Set `ALLOW_JSON_FALLBACK=true` only if you deliberately want a non-persistent instance.
