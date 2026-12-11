import { app, pollPendingEvaluations } from "./app.js";
import { briefError, guardedTicker, installProcessGuards } from "./worker.js";
import { config, reppoConfigured } from "./config.js";
import { initializeDatabase } from "./repositories.js";

// Probe PostgreSQL once at startup: if DATABASE_URL points at an
// unreachable instance, initializeDatabase logs a warning and the API
// runs on the JSON file store instead of crashing on the first request.
installProcessGuards();
try { await initializeDatabase(); }
catch (e) { console.error(e instanceof Error ? e.message : String(e)); process.exit(1); } // production without a reachable database: stop instead of running on throwaway storage

app.listen(config.port, () => console.log(`AgentShield API listening on :${config.port}`));

// Background evaluation worker: polls PENDING Reppo evaluations and
// re-evaluates their decisions on settlement. Disabled without a Reppo key.
if (reppoConfigured()) {
  // The current Reppo API settles in ~30-90s, so poll often (cheap: at most one pending evaluation per account).
  const pollMs = Number(process.env.REPPO_POLL_MS ?? 15_000);
  // Guarded: a database outage is logged and retried on the next tick - it must never crash the API.
  const tick = guardedTicker(pollPendingEvaluations, (e) => console.error(`[agentshield] Reppo worker tick failed (will retry): ${briefError(e)}`));
  setInterval(() => { void tick(); }, pollMs).unref();
  console.log(`Reppo polling worker enabled (${Math.round(pollMs / 1000)}s interval)`);
}
