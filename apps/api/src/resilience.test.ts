import { describe, expect, it, vi } from "vitest";
import { withPoolParams } from "./dbUrl.js";
import { briefError, guardedTicker } from "./worker.js";

describe("guardedTicker: background jobs can fail without killing the API", () => {
  it("a rejecting job never throws, is reported once, and the next tick runs normally", async () => {
    let calls = 0; const errors: unknown[] = [];
    const tick = guardedTicker(async () => { calls++; if (calls === 1) throw new Error("Can't reach database server at `postgres.railway.internal:5432`"); }, (e) => errors.push(e));
    await expect(tick()).resolves.toBeUndefined();
    await expect(tick()).resolves.toBeUndefined();
    expect(calls).toBe(2); expect(errors).toHaveLength(1);
  });
  it("overlapping ticks are skipped while one is still running (no pile-up on a slow database)", async () => {
    let release!: () => void; const job = vi.fn(() => new Promise<void>((r) => { release = r; }));
    const tick = guardedTicker(job);
    const first = tick(); await tick(); await tick();
    expect(job).toHaveBeenCalledTimes(1);
    release(); await first;
    const second = tick(); release(); await second;
    expect(job).toHaveBeenCalledTimes(2);
  });
  it("a throwing error handler cannot break the ticker", async () => {
    const tick = guardedTicker(async () => { throw new Error("x"); }, () => { throw new Error("logger broke"); });
    await expect(tick()).resolves.toBeUndefined();
    await expect(tick()).resolves.toBeUndefined();
  });
  it("briefError reduces a huge multi-line Prisma error to one useful line", () => {
    const big = "\nInvalid `prisma.evaluation.findMany()` invocation:\n\n\nCan't reach database server at `postgres.railway.internal:5432`\n\nPlease make sure your database server is running.";
    expect(briefError(new Error(big))).toBe("Can't reach database server at `postgres.railway.internal:5432`");
    expect(briefError(new Error("Timed out fetching a new connection from the connection pool. (Current connection pool timeout: 10, connection limit: 49)"))).toMatch(/^Timed out fetching/);
    expect(briefError("plain string")).toBe("plain string");
    expect(briefError(new Error("x".repeat(1000))).length).toBeLessThanOrEqual(240);
  });
});

describe("withPoolParams: a sane Postgres pool", () => {
  const base = "postgresql://user:p%40ss@postgres.railway.internal:5432/railway";
  it("adds a 10-connection pool and a 30s wait when none is set", () => { expect(withPoolParams(base, {})).toBe(`${base}?connection_limit=10&pool_timeout=30`); });
  it("appends with & when the URL already has a query string, without re-encoding anything", () => { expect(withPoolParams(`${base}?schema=public`, {})).toBe(`${base}?schema=public&connection_limit=10&pool_timeout=30`); });
  it("never overrides values already in DATABASE_URL", () => {
    expect(withPoolParams(`${base}?connection_limit=3&pool_timeout=5`, {})).toBe(`${base}?connection_limit=3&pool_timeout=5`);
    expect(withPoolParams(`${base}?connection_limit=3`, {})).toBe(`${base}?connection_limit=3&pool_timeout=30`);
  });
  it("is tunable with DB_POOL_SIZE and DB_POOL_TIMEOUT", () => { expect(withPoolParams(base, { DB_POOL_SIZE: "5", DB_POOL_TIMEOUT: "60" })).toBe(`${base}?connection_limit=5&pool_timeout=60`); });
  it("leaves an empty value alone", () => { expect(withPoolParams("", {})).toBe(""); });
});
