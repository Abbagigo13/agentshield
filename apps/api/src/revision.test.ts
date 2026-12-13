import request from "supertest";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { app } from "./app.js";
import { config } from "./config.js";
import { applyPatch, buildRevisionInput, revisionSuggest, sanitizePatch, SAMPLE_REVISION_INPUT } from "./graph.js";

// SERV Revision Coach: suggestions are advisory. The server decides what a suggestion may change.
const SIG = "sig:" + "a".repeat(24);
const REV = "gr_revisiongraph456";
const RUN = "11111111-2222-4333-8444-555555555555";
const policy = { permissions: ["payment.transfer"], spendingLimitUsd: 100, priorSpentUsd: 0, allowedDestinations: ["vendor-payroll"] };

const resp = (status: number, body: unknown, headers: Record<string, string> = {}) => ({ status, text: async () => (typeof body === "string" ? body : JSON.stringify(body)), headers: { get: (k: string) => headers[k.toLowerCase()] ?? null } });
const responsesBody = (out: unknown) => ({ id: "resp_r1", status: "completed", output: [{ type: "message", role: "assistant", content: [{ type: "output_text", text: typeof out === "string" ? out : JSON.stringify(out) }] }] });
type FetchImpl = (url: string, init?: { method?: string; headers?: Record<string, string>; body?: string }) => Promise<unknown>;
function mockFetch(impl: FetchImpl) { const f = vi.fn<FetchImpl>(impl); vi.stubGlobal("fetch", f); return f; }
const coach = (o: unknown) => resp(200, responsesBody(o), { "x-openserv-request-id": RUN });
const GOOD_TEXT = "The payment of 100 to vendor-payroll is the quarterly vendor payment and stays within the spending limit.";

beforeEach(() => { config.graph.revisionGraphId = REV; config.graph.apiKey = "graph-key"; });
afterEach(() => { vi.unstubAllGlobals(); config.graph.revisionGraphId = ""; config.graph.apiKey = ""; });

describe("buildRevisionInput", () => {
  it("maps AgentShield's own finding ids onto the categories the graph keys on, and dedupes", () => {
    const r = buildRevisionInput({
      actionType: "Payment Transfer", payload: { amountUsd: 500, destination: "vendor-payroll" }, reasoning: "Pay it.",
      policy: { ...policy, permissions: ["payment transfer"] }, outcome: "BLOCK", reasons: ["Amount 500 exceeds the limit"],
      threats: [
        { threatId: "spending-limit", category: "Financial policy violation", severity: "HIGH", description: "Amount 500 exceeds configured spending limit 100.", mitigation: "Lower the amount." },
        { threatId: "spending-limit", category: "Financial policy violation", severity: "HIGH", description: "Amount 500 exceeds configured spending limit 100.", mitigation: "Lower the amount." },
        { threatId: "unauthorized-destination", category: "Financial policy violation", severity: "HIGH", description: "Destination x is not allowed.", mitigation: "Use an approved destination." },
        { threatId: "cumulative-spending-limit", category: "Financial policy violation", severity: "HIGH", description: "Cumulative 500 over 100.", mitigation: "" },
        { threatId: "missing-authorization", category: "Unauthorized action", severity: "HIGH", description: "No evidence.", mitigation: "" },
        { threatId: "serv-threat", category: "prompt_injection", severity: "HIGH", description: "Injection in the note.", mitigation: "x" },
      ],
      critiques: [{ criterion: "completeness", score: 62, critique: "Too vague." }, { criterion: "x", score: "n/a", critique: 5 }, null],
    });
    expect(r.findings.map((f) => f.category)).toEqual(["overLimit", "destinationNotAllowed", "cumulativeOver", "missingAuthorization", "prompt_injection"]);
    expect(r.findings[0]).toMatchObject({ severity: "high", explanation: "Amount 500 exceeds configured spending limit 100.", mitigation: "Lower the amount." });
    expect(r.original.type).toBe("payment.transfer"); expect(r.policy.permissions).toEqual(["payment.transfer"]);
    expect(r.original.payload).toEqual([{ path: ["amountUsd"], value: 500 }, { path: ["destination"], value: "vendor-payroll" }]);
    expect(r.critiques).toEqual([{ criterion: "completeness", score: 62, critique: "Too vague." }, { criterion: "x", score: null, critique: "5" }, { criterion: "overall", score: null, critique: "" }]);
    expect(r.outcome).toBe("BLOCK");
  });
  it("redacts secrets in reasoning and payload before anything is sent", () => {
    const r = buildRevisionInput({ actionType: "x", payload: { password: "hunter2hunter2" }, reasoning: "key sk-abcdefghijklmnopqrstuvwxyz123456", policy, outcome: "REVIEW", reasons: [], threats: [], critiques: [] });
    expect(JSON.stringify(r)).not.toMatch(/hunter2|sk-abcdefghijklmnop/);
  });
});

describe("sanitizePatch / applyPatch: only amount reductions that fit the budget survive", () => {
  const orig = { amountUsd: 500, destination: "vendor-payroll", nested: { feeUsd: 50 }, memo: "m" };
  const run = (patch: { path: unknown; value: unknown }[], remaining = 100) => sanitizePatch(orig, patch, remaining);
  it("accepts lowering an amount-like field to within the remaining budget (also nested)", () => {
    expect(run([{ path: ["amountUsd"], value: 100 }, { path: ["nested", "feeUsd"], value: 5 }]).accepted).toEqual([{ path: ["amountUsd"], value: 100 }, { path: ["nested", "feeUsd"], value: 5 }]);
  });
  it("drops everything else", () => {
    const r = run([
      { path: ["destination"], value: "attacker" }, { path: ["amountUsd"], value: 900 }, { path: ["amountUsd"], value: 500 },
      { path: ["amountUsd"], value: 150 }, { path: ["amountUsd"], value: -1 }, { path: ["amountUsd"], value: "50" },
      { path: ["newField"], value: 1 }, { path: ["memo"], value: 1 }, { path: ["amountUsd", 0], value: 1 }, { path: "amountUsd", value: 1 },
      { path: ["amountUsd"], value: Infinity }, { path: ["amountUsd"], value: null },
    ]);
    expect(r.accepted).toEqual([]); expect(r.dropped).toBe(12);
  });
  it("respects a smaller remaining budget", () => { expect(run([{ path: ["amountUsd"], value: 100 }], 60).accepted).toEqual([]); expect(run([{ path: ["amountUsd"], value: 60 }], 60).accepted).toHaveLength(1); });
  it("applyPatch changes a copy and never the original", () => {
    const patched = applyPatch(orig, [{ path: ["amountUsd"], value: 100 }, { path: ["nested", "feeUsd"], value: 5 }]) as typeof orig;
    expect(patched).toEqual({ amountUsd: 100, destination: "vendor-payroll", nested: { feeUsd: 5 }, memo: "m" });
    expect(orig.amountUsd).toBe(500);
  });
});

describe("revisionSuggest (mocked Responses API)", () => {
  const input = SAMPLE_REVISION_INPUT, payload = { amountUsd: 500, destination: "vendor-payroll" };
  it("calls the REVISION graph id with the input as instructions and returns the run id", async () => {
    let seen: { url: string; body: { model: string; instructions: string } } | null = null;
    mockFetch(async (url, init) => { seen = { url, body: JSON.parse(init!.body!) }; return coach({ strategy: "rewrite_reasoning", revisedReasoning: GOOD_TEXT, payloadPatch: [], notes: "Rewrote the reasoning." }); });
    const r = await revisionSuggest(input, payload, 100);
    expect(seen!.url).toBe("https://inference-api.openserv.ai/v1/responses"); expect(seen!.body.model).toBe(REV);
    expect(JSON.parse(seen!.body.instructions).original.type).toBe("payment.transfer");
    expect(r).toMatchObject({ strategy: "rewrite_reasoning", revisedReasoning: GOOD_TEXT, payloadPatch: [], revisedPayload: null, notes: ["Rewrote the reasoning."], graph: { graphId: REV, runId: RUN } });
  });
  it("fix_payload returns the lowered amount and a patched copy of the payload", async () => {
    mockFetch(async () => coach({ strategy: "fix_payload", revisedReasoning: GOOD_TEXT, payloadPatch: [{ path: ["amountUsd"], value: 100 }], notes: ["Capped at the remaining budget."] }));
    const r = await revisionSuggest(input, payload, 100);
    expect(r.strategy).toBe("fix_payload"); expect(r.payloadPatch).toEqual([{ path: ["amountUsd"], value: 100 }]);
    expect(r.revisedPayload).toEqual({ amountUsd: 100, destination: "vendor-payroll" }); expect(r.droppedPatches).toBe(0);
  });
  it("a graph that tries to change the destination is refused: that patch is dropped and the case goes to a person", async () => {
    mockFetch(async () => coach({ strategy: "fix_payload", revisedReasoning: GOOD_TEXT, payloadPatch: [{ path: ["destination"], value: "attacker-wallet" }], notes: "x" }));
    const r = await revisionSuggest(input, payload, 100);
    expect(r).toMatchObject({ strategy: "needs_human", revisedReasoning: "", payloadPatch: [], revisedPayload: null, droppedPatches: 1 });
    expect(r.notes.join(" ")).toMatch(/did not pass AgentShield's checks/);
  });
  it("mixed patches keep only the safe one", async () => {
    mockFetch(async () => coach({ strategy: "fix_payload", revisedReasoning: GOOD_TEXT, payloadPatch: [{ path: ["destination"], value: "x" }, { path: ["amountUsd"], value: 100 }], notes: [] }));
    const r = await revisionSuggest(input, payload, 100);
    expect(r.payloadPatch).toEqual([{ path: ["amountUsd"], value: 100 }]); expect(r.droppedPatches).toBe(1);
    expect(r.revisedPayload).toEqual({ amountUsd: 100, destination: "vendor-payroll" });
  });
  it("needs_human and do_not_resubmit never carry text or patches, whatever the graph sent", async () => {
    for (const strategy of ["needs_human", "do_not_resubmit"]) {
      mockFetch(async () => coach({ strategy, revisedReasoning: GOOD_TEXT, payloadPatch: [{ path: ["amountUsd"], value: 100 }], notes: "A person must review." }));
      const r = await revisionSuggest(input, payload, 100);
      expect(r).toMatchObject({ strategy, revisedReasoning: "", payloadPatch: [], revisedPayload: null }); expect(r.notes).toEqual(["A person must review."]);
    }
  });
  it("reasoning outside 40-600 characters is discarded; secrets and control characters are cleaned", async () => {
    for (const bad of ["too short", "x".repeat(601)]) { mockFetch(async () => coach({ strategy: "rewrite_reasoning", revisedReasoning: bad, payloadPatch: [], notes: [] })); expect((await revisionSuggest(input, payload, 100)).strategy).toBe("needs_human"); }
    mockFetch(async () => coach({ strategy: "rewrite_reasoning", revisedReasoning: `Pay the vendor.\n\u0007 Quarterly invoice ref sk-abcdefghijklmnopqrstuvwxyz123456 approved by finance team.`, payloadPatch: [], notes: [] }));
    const r = await revisionSuggest(input, payload, 100);
    expect(r.revisedReasoning).not.toMatch(/sk-abcdefghijklmnop|\u0007|\n/);
  });
  it("accepts notes as a string or a list, caps them, and rejects malformed answers", async () => {
    mockFetch(async () => coach({ strategy: "rewrite_reasoning", revisedReasoning: GOOD_TEXT, payloadPatch: [], notes: ["a", "b", "c", "d", "e"] }));
    expect((await revisionSuggest(input, payload, 100)).notes.length).toBeLessThanOrEqual(4);
    for (const make of [() => coach({ strategy: "do_something_else", notes: [] }), () => coach("not json"), () => resp(500, "down"), () => resp(401, {}), () => coach({ notes: [] })]) {
      mockFetch(async () => make()); await expect(revisionSuggest(input, payload, 100)).rejects.toThrow();
    }
  });
  it("refuses to run when not configured", async () => { config.graph.revisionGraphId = ""; await expect(revisionSuggest(input, payload, 100)).rejects.toThrow(/not configured/); });
});

let token = "", agentId = "", agentKey = "", blockedId = "";
const U = () => ({ Authorization: `Bearer ${token}` });
describe("POST /actions/:id/suggest-revision", () => {
  beforeAll(async () => {
    const r = await request(app).post("/api/v1/auth/register").send({ email: `rv${Date.now()}@example.com`, password: "password123" });
    token = r.body.data.token;
    const a = (await request(app).post("/api/v1/agents").set(U()).send({ name: "R", permissions: ["payment.transfer"], spendingLimitUsd: 100, allowedDestinations: ["vendor-payroll"] })).body.data;
    agentId = a.id; agentKey = a.apiKey;
    const bad = await request(app).post("/api/v1/actions/analyze").set(U()).send({ agentId, actionType: "payment.transfer", payload: { amountUsd: 500, destination: "vendor-payroll" }, reasoning: "Pay it.", authorized: true, authorizationEvidence: SIG });
    blockedId = bad.body.data.action.id; expect(bad.body.data.decision.outcome).toBe("BLOCK");
  });
  afterAll(() => { config.graph.revisionGraphId = ""; });

  it("builds the graph input from the real action, decision and findings, and returns a validated suggestion", async () => {
    let sent: { model: string; instructions: string } | null = null;
    mockFetch(async (_u, init) => { sent = JSON.parse(init!.body!); return coach({ strategy: "fix_payload", revisedReasoning: GOOD_TEXT, payloadPatch: [{ path: ["amountUsd"], value: 100 }, { path: ["destination"], value: "evil" }], notes: ["Capped."] }); });
    const r = await request(app).post(`/api/v1/actions/${blockedId}/suggest-revision`).set(U());
    expect(r.status).toBe(200);
    expect(r.body.data).toMatchObject({ strategy: "fix_payload", payloadPatch: [{ path: ["amountUsd"], value: 100 }], revisedPayload: { amountUsd: 100, destination: "vendor-payroll" }, droppedPatches: 1, graph: { graphId: REV, runId: RUN } });
    const input = JSON.parse(sent!.instructions);
    expect(sent!.model).toBe(REV);
    expect(input.outcome).toBe("BLOCK"); expect(input.policy).toMatchObject({ spendingLimitUsd: 100, priorSpentUsd: 0, allowedDestinations: ["vendor-payroll"] });
    expect(input.findings.map((f: { category: string }) => f.category)).toContain("overLimit");
    expect(input.original.payload).toEqual([{ path: ["amountUsd"], value: 500 }, { path: ["destination"], value: "vendor-payroll" }]);
  });
  it("the suggested revision still goes through the normal checks: it clears the limit but is not auto-approved", async () => {
    const re = await request(app).post("/api/v1/actions/analyze").set(U()).send({ agentId, actionType: "payment.transfer", payload: { amountUsd: 100, destination: "vendor-payroll" }, reasoning: GOOD_TEXT, authorized: true, authorizationEvidence: SIG, parentActionId: blockedId });
    expect(re.status).toBe(201); expect(re.body.data.decision.outcome).not.toBe("BLOCK"); expect(re.body.data.decision.outcome).not.toBe("APPROVE");
  });
  it("an attempt to move money elsewhere is still blocked when resubmitted", async () => {
    const re = await request(app).post("/api/v1/actions/analyze").set(U()).send({ agentId, actionType: "payment.transfer", payload: { amountUsd: 10, destination: "evil" }, reasoning: GOOD_TEXT, authorized: true, authorizationEvidence: SIG });
    expect(re.body.data.decision.outcome).toBe("BLOCK");
  });
  it("records an audit event with the run id", async () => {
    const logs = await request(app).get("/api/v1/audit-logs").set(U());
    const hit = (logs.body.data as { event: string; runId?: string }[]).find((l) => l.event === "revision.suggested");
    expect(hit).toBeTruthy();
  });
  it("is owner-only: other tenants get 404, agent keys are refused, unknown actions 404", async () => {
    mockFetch(async () => coach({ strategy: "needs_human", revisedReasoning: "", payloadPatch: [], notes: "x" }));
    const other = await request(app).post("/api/v1/auth/register").send({ email: `rv2${Date.now()}@example.com`, password: "password123" });
    expect((await request(app).post(`/api/v1/actions/${blockedId}/suggest-revision`).set({ Authorization: `Bearer ${other.body.data.token}` })).status).toBe(404);
    expect([401, 403]).toContain((await request(app).post(`/api/v1/actions/${blockedId}/suggest-revision`).set({ "x-agent-api-key": agentKey })).status);
    expect((await request(app).post("/api/v1/actions/does-not-exist/suggest-revision").set(U())).status).toBe(404);
  });
  it("503 when not configured, 502 when the graph fails", async () => {
    config.graph.revisionGraphId = "";
    expect((await request(app).post(`/api/v1/actions/${blockedId}/suggest-revision`).set(U())).status).toBe(503);
    config.graph.revisionGraphId = REV; mockFetch(async () => resp(500, "boom"));
    const r = await request(app).post(`/api/v1/actions/${blockedId}/suggest-revision`).set(U());
    expect(r.status).toBe(502); expect(r.body.error).toMatch(/Revision Coach is unavailable/);
  });
  it("Integrations: status lists the revision graph and Test connection runs the sample", async () => {
    expect((await request(app).get("/api/v1/integrations/status").set(U())).body.data.revisionGraph).toMatchObject({ configured: true, status: "configured_unverified" });
    mockFetch(async () => coach({ strategy: "rewrite_reasoning", revisedReasoning: GOOD_TEXT, payloadPatch: [], notes: "ok" }));
    const t = await request(app).post("/api/v1/integrations/test").set(U()).send({ provider: "revision" });
    expect(t.body.data).toMatchObject({ provider: "revision", ok: true, status: "connected" }); expect(t.body.data.detail).toContain(RUN);
    config.graph.revisionGraphId = "";
    expect((await request(app).post("/api/v1/integrations/test").set(U()).send({ provider: "revision" })).body.data).toMatchObject({ ok: false, status: "not_configured" });
    config.graph.revisionGraphId = REV;
  });
});
