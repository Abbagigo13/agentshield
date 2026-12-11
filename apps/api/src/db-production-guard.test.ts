import { afterAll, describe, expect, it } from "vitest";
import { fallbackForbidden } from "./dbUrl.js";

// Production setup must happen before the app modules load (config reads NODE_ENV/JWT_SECRET at import time).
const saved = { ...process.env };
process.env.NODE_ENV = "production";
process.env.JWT_SECRET = "p".repeat(48);
process.env.AGENTSHIELD_STORE = `/tmp/agentshield-prod-guard-${Date.now()}.json`;
delete process.env.DATABASE_URL; delete process.env.ALLOW_JSON_FALLBACK;
const { initializeDatabase, prismaEnabled } = await import("./repositories.js");
afterAll(() => { for (const k of ["NODE_ENV", "JWT_SECRET", "AGENTSHIELD_STORE", "DATABASE_URL", "ALLOW_JSON_FALLBACK"]) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; } });

describe("fallbackForbidden: production must not silently run on the throwaway JSON store", () => {
  it("is forbidden in production unless explicitly allowed", () => {
    expect(fallbackForbidden({ NODE_ENV: "production" })).toBe(true);
    expect(fallbackForbidden({ NODE_ENV: "production", ALLOW_JSON_FALLBACK: "false" })).toBe(true);
    expect(fallbackForbidden({ NODE_ENV: "production", ALLOW_JSON_FALLBACK: "true" })).toBe(false);
  });
  it("stays allowed in development and tests", () => {
    for (const NODE_ENV of ["development", "test", undefined]) expect(fallbackForbidden({ NODE_ENV } as NodeJS.ProcessEnv)).toBe(false);
  });
});

describe("initializeDatabase in production", () => {
  it("refuses to start without DATABASE_URL and says how to fix it", async () => {
    await expect(initializeDatabase()).rejects.toThrow(/DATABASE_URL is not set.*Postgres\.DATABASE_URL/s);
    expect(prismaEnabled()).toBe(false);
  });
  it("runs on the JSON store only when ALLOW_JSON_FALLBACK=true is set on purpose", async () => {
    process.env.ALLOW_JSON_FALLBACK = "true";
    await expect(initializeDatabase()).resolves.toBe(false);
    delete process.env.ALLOW_JSON_FALLBACK;
  });
  it("refuses to start when DATABASE_URL points at an unreachable database", async () => {
    process.env.DATABASE_URL = "postgresql://user:pass@127.0.0.1:1/agentshield_unreachable";
    await expect(initializeDatabase()).rejects.toThrow(/FATAL: PostgreSQL is unreachable/);
    expect(prismaEnabled()).toBe(false);
  });
});
