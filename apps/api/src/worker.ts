/** Background-work safety. A database blip must never take the API down:
 *  Node exits on an unhandled promise rejection, and the old poller did
 *  `void pollPendingEvaluations()` - so one unreachable-database error crashed the process. */

/** Wrap a background job so it never throws and never overlaps itself (overlapping ticks on a slow
 *  database pile up queries and exhaust the connection pool). */
export function guardedTicker(job: () => Promise<unknown>, onError: (e: unknown) => void = defaultLog) {
  let running = false;
  return async (): Promise<void> => {
    if (running) return;
    running = true;
    try { await job(); } catch (e) { try { onError(e); } catch { /* logging must not throw */ } } finally { running = false; }
  };
}

/** One readable line from a (possibly very long, multi-line) Prisma/driver error. */
export function briefError(e: unknown): string {
  const msg = e instanceof Error ? e.message : String(e);
  const lines = msg.split("\n").map((l) => l.trim()).filter(Boolean);
  const hit = lines.find((l) => /can't reach database|timed out fetching|connection|ECONN|P\d{4}/i.test(l)) ?? lines[lines.length - 1] ?? msg;
  return hit.slice(0, 240);
}

function defaultLog(e: unknown) { console.error(`[agentshield] background job failed (will retry): ${briefError(e)}`); }

/** Keep the process alive on stray rejections from background work; they are logged, not fatal. */
export function installProcessGuards(log: (msg: string) => void = (m) => console.error(m)) {
  process.on("unhandledRejection", (reason) => log(`[agentshield] unhandled rejection (kept running): ${briefError(reason)}`));
}
