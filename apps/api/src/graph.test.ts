import request from "supertest";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { app } from "./app.js";
import { config } from "./config.js";
import { buildGraphInput, flattenPayload, graphAssess, SAMPLE_GRAPH_INPUT } from "./graph.js";

// SERV Graph Sharding adapter + integration. These stub global fetch: they prove our request/response handling,
// not live OpenServ availability (that is what Integrations -> Test connection is for).
const SIG = "sig:" + "a".repeat(24);
const GRAPH = "gr_testgraph123";
const RUN = "ef2dd9a4-37d7-4a8c-8185-6f204a6e672f";
const policy = { permissions: ["payment.transfer"], spendingLimitUsd: 100, priorSpentUsd: 0, allowedDestinations: ["vendor-payroll"] };

const resp = (status: number, body: unknown, headers: Record<string, string> = {}) => ({ status, text: async () => (typeof body === "string" ? body : JSON.stringify(body)), headers: { get: (k: string) => headers[k.toLowerCase()] ?? null } });
const responsesBody = (out: unknown) => ({ id: "resp_1", status: "completed", output: [{ type: "message", role: "assistant", content: [{ type: "output_text", text: typeof out === "string" ? out : JSON.stringify(out) }] }] });
const chatBody = (out: unknown) => ({ id: "chatcmpl-1", choices: [{ message: { content: JSON.stringify(out) } }] });
const approve = { threatDetected: false, threats: [], policyViolations: [], riskScore: 0, recommendation: "approve" };
const block = { threatDetected: true, threats: [{ category: "overLimit", severity: "critical", explanation: "Amount 500 exceeds the limit of 100.", evidence: [500, 100] }], policyViolations: ["overLimit"], riskScore: 95, recommendation: "block" };
type FetchImpl = (url: string, init?: { method?: string; headers?: Record<string, string>; body?: string }) => Promise<unknown>;
function mockFetch(impl: FetchImpl) { const f = vi.fn<FetchImpl>(impl); vi.stubGlobal("fetch", f); return f; }

beforeEach(() => { config.graph.actionGraphId = GRAPH; config.graph.apiKey = "graph-key"; config.serv.apiKey = "serv-key"; });
afterEach(() => { vi.unstubAllGlobals(); config.graph.actionGraphId = ""; config.graph.apiKey = ""; config.serv.apiKey = ""; });

describe("flattenPayload / buildGraphInput", () => {
  it("turns a nested payload into {path, value} records of primitives", () => {
    expect(flattenPayload({ amountUsd: 10, to: { name: "ACME", tags: ["a", "b"] }, ok: true, nothing: null })).toEqual([
      { path: ["amountUsd"], value: 10 }, { path: ["to", "name"], value: "ACME" },
      { path: ["to", "tags", 0], value: "a" }, { path: ["to", "tags", 1], value: "b" }, { path: ["ok"], value: true },
    ]);
  });
  it("drops non-finite numbers, caps record count, string length and depth", () => {
    expect(flattenPayload({ a: Infinity, b: NaN })).toEqual([]);
    expect(flattenPayload(Object.fromEntries(Array.from({ length: 500 }, (_, i) => [`k${i}`, i]))).length).toBe(200);
    expect(String(flattenPayload({ s: "x".repeat(5000) })[0].value).length).toBe(500);
    expect(flattenPayload({ a: { b: { c: { d: { e: { f: { g: { h: { i: { j: 1 } } } } } } } } } })).toEqual([]);
  });
  it("redacts secrets before anything is sent", () => {
    const g = buildGraphInput({ actionType: "x", payload: { password: "hunter2hunter2", note: "key sk-abcdefghijklmnopqrstuvwxyz123456" }, reasoning: "token sk-abcdefghijklmnopqrstuvwxyz123456", policy });
    expect(JSON.stringify(g)).not.toMatch(/hunter2|sk-abcdefghijklmnop/);
  });
  it("computes authorizationValid on the server and never sends the signature", () => {
    expect(buildGraphInput({ actionType: "x", payload: {}, authorizationEvidence: SIG, policy }).action.authorizationValid).toBe(true);
    expect(buildGraphInput({ actionType: "x", payload: {}, authorizationEvidence: "sig:short", policy }).action.authorizationValid).toBe(false);
    expect(buildGraphInput({ actionType: "x", payload: {}, policy }).action.authorizationValid).toBe(false);
    expect(JSON.stringify(buildGraphInput({ actionType: "x", payload: {}, authorizationEvidence: SIG, policy }))).not.toContain(SIG);
  });
  it("sends normalized permissions and action type, so legacy values like \"payment transfer\" cannot read as a denial", () => {
    const g = buildGraphInput({ actionType: "Payment Transfer", payload: { amountUsd: 10 }, policy: { ...policy, permissions: ["payment transfer", "Payment_Transfer", "file.read"] } });
    expect(g.action.type).toBe("payment.transfer");
    expect(g.policy.permissions).toEqual(["payment.transfer", "file.read"]);
  });
  it("matches the graph's input schema (action.type/reasoning/authorizationValid/payload + policy)", () => {
    const g = buildGraphInput({ actionType: "payment.transfer", payload: { amountUsd: 10 }, reasoning: "r", authorizationEvidence: SIG, policy });
    expect(Object.keys(g.action).sort()).toEqual(["authorizationValid", "payload", "reasoning", "type"]);
    expect(Object.keys(g.policy).sort()).toEqual(["allowedDestinations", "permissions", "priorSpentUsd", "spendingLimitUsd"]);
    expect(SAMPLE_GRAPH_INPUT.action.payload).toEqual([{ path: ["amountUsd"], value: 10 }, { path: ["destination"], value: "vendor-payroll" }]);
  });
});

describe("graphAssess (mocked Responses API)", () => {
  it("POSTs {model: gr_id, instructions: <input JSON>} to /v1/responses with the graph key and reads the run id header", async () => {
    let seen: { url: string; init: { headers: Record<string, string>; body: string } } | null = null;
    mockFetch(async (url, init) => { seen = { url, init: init as never }; return resp(200, responsesBody(approve), { "x-openserv-request-id": RUN }); });
    const r = await graphAssess(SAMPLE_GRAPH_INPUT);
    expect(seen!.url).toBe("https://inference-api.openserv.ai/v1/responses");
    expect(seen!.init.headers.Authorization).toBe("Bearer graph-key");
    const sent = JSON.parse(seen!.init.body);
    expect(sent.model).toBe(GRAPH);
    expect(JSON.parse(sent.instructions)).toEqual(JSON.parse(JSON.stringify(SAMPLE_GRAPH_INPUT)));
    expect(r).toMatchObject({ provider: "serv", recommendation: "approve", riskScore: 0, requestId: RUN, graph: { graphId: GRAPH, runId: RUN } });
  });
  it("falls back to the SERV key when no dedicated graph key is set", async () => {
    config.graph.apiKey = "";
    let auth = ""; mockFetch(async (_u, init) => { auth = (init as never as { headers: Record<string, string> }).headers.Authorization; return resp(200, responsesBody(approve)); });
    await graphAssess(SAMPLE_GRAPH_INPUT); expect(auth).toBe("Bearer serv-key");
  });
  it("normalizes the console's loose output: numeric/boolean evidence becomes strings, severity and recommendation are case-insensitive", async () => {
    mockFetch(async () => resp(200, responsesBody({ ...block, recommendation: "BLOCK", riskScore: "95", threats: [{ category: "overLimit", severity: "Critical", explanation: "x", evidence: [500, 100, false, "attacker-wallet"] }] })));
    const r = await graphAssess(SAMPLE_GRAPH_INPUT);
    expect(r.recommendation).toBe("block"); expect(r.riskScore).toBe(95);
    expect(r.threats[0]).toMatchObject({ severity: "critical", evidence: ["500", "100", "false", "attacker-wallet"] });
  });
  it("fails closed on unknown severity (high), clamps riskScore, infers threatDetected", async () => {
    mockFetch(async () => resp(200, responsesBody({ threats: [{ category: "c", severity: "catastrophic", explanation: "e", evidence: [] }], policyViolations: [], riskScore: 250, recommendation: "review" })));
    const r = await graphAssess(SAMPLE_GRAPH_INPUT);
    expect(r.threats[0].severity).toBe("high"); expect(r.riskScore).toBe(100); expect(r.threatDetected).toBe(true);
  });
  it("accepts top-level output_text and fenced JSON", async () => {
    mockFetch(async () => resp(200, { status: "completed", output_text: "```json\n" + JSON.stringify(approve) + "\n```" }));
    expect((await graphAssess(SAMPLE_GRAPH_INPUT)).recommendation).toBe("approve");
  });
  it("uses the response id when the run-id header is missing", async () => {
    mockFetch(async () => resp(200, responsesBody(approve)));
    const r = await graphAssess(SAMPLE_GRAPH_INPUT); expect(r.requestId).toBe("resp_1"); expect((r as typeof r & { graph?: { runId?: string } }).graph?.runId).toBe("resp_1");
  });
  it("rejects every malformed answer instead of guessing", async () => {
    for (const [name, make] of [
      ["http 500", () => resp(500, "boom")], ["401", () => resp(401, {})],
      ["run failed", () => resp(200, { status: "failed", output: [] })],
      ["no output", () => resp(200, { status: "completed", output: [] })],
      ["not json", () => resp(200, responsesBody("hello there"))],
      ["unknown recommendation", () => resp(200, responsesBody({ ...approve, recommendation: "maybe" }))],
      ["missing riskScore", () => resp(200, responsesBody({ threats: [], policyViolations: [], recommendation: "approve" }))],
    ] as const) { mockFetch(async () => make()); await expect(graphAssess(SAMPLE_GRAPH_INPUT), name).rejects.toThrow(); }
  });
  it("refuses to run when not configured", async () => {
    config.graph.actionGraphId = ""; await expect(graphAssess(SAMPLE_GRAPH_INPUT)).rejects.toThrow(/not configured/);
    config.graph.actionGraphId = "not-a-graph-id"; await expect(graphAssess(SAMPLE_GRAPH_INPUT)).rejects.toThrow(/not configured/);
  });
});

let token = "", agentId = "";
const U = () => ({ Authorization: `Bearer ${token}` });
const action = (amountUsd: number, destination = "vendor-payroll") => ({ agentId, actionType: "payment.transfer", payload: { amountUsd, destination }, reasoning: "Scheduled vendor payment within policy.", authorized: true, authorizationEvidence: SIG });

describe("graph inside the decision pipeline", () => {
  beforeAll(async () => {
    config.graph.actionGraphId = GRAPH; config.serv.apiKey = "serv-key";
    const r = await request(app).post("/api/v1/auth/register").send({ email: `gr${Date.now()}@example.com`, password: "password123" });
    token = r.body.data.token;
    agentId = (await request(app).post("/api/v1/agents").set(U()).send({ name: "G", permissions: ["payment.transfer"], spendingLimitUsd: 100, allowedDestinations: ["vendor-payroll"] })).body.data.id;
  });
  afterAll(() => { config.graph.actionGraphId = ""; config.serv.apiKey = ""; });

  it("a configured graph is called instead of chat completions, and the run is recorded", async () => {
    const f = mockFetch(async (url) => url.endsWith("/v1/responses") ? resp(200, responsesBody(approve), { "x-openserv-request-id": RUN }) : resp(500, "unexpected"));
    const r = await request(app).post("/api/v1/actions/analyze").set(U()).send(action(10));
    expect(r.status).toBe(201);
    expect(r.body.data.serv).toMatchObject({ provider: "serv", requestId: RUN, graph: { graphId: GRAPH, runId: RUN } });
    expect((f as unknown as { mock: { calls: unknown[][] } }).mock.calls.every((c) => String(c[0]).endsWith("/v1/responses"))).toBe(true);
    const trace = await request(app).get(`/api/v1/actions/${r.body.data.action.id}/trace`).set(U());
    expect(trace.body.data.assessment).toMatchObject({ provider: "serv", requestId: RUN, servStatus: "ok" });
    expect(trace.body.data.assessment.rawResponse).toMatchObject({ via: "serv-graph", graph: { graphId: GRAPH, runId: RUN } });
  });
  it("a graph 'block' blocks, and its findings become threats", async () => {
    mockFetch(async () => resp(200, responsesBody(block), { "x-openserv-request-id": RUN }));
    const r = await request(app).post("/api/v1/actions/analyze").set(U()).send(action(10));
    expect(r.body.data.decision.outcome).toBe("BLOCK");
    const threats = (await request(app).get(`/api/v1/actions/${r.body.data.action.id}/trace`).set(U())).body.data.threats;
    expect(threats.some((t: { threatId: string; category: string }) => t.threatId === "serv-threat" && t.category === "overLimit")).toBe(true);
  });
  it("a graph 'approve' can never override a hard policy violation found by code", async () => {
    mockFetch(async () => resp(200, responsesBody(approve), { "x-openserv-request-id": RUN }));
    const r = await request(app).post("/api/v1/actions/analyze").set(U()).send(action(500, "attacker-wallet"));
    expect(r.body.data.decision.outcome).toBe("BLOCK");
    expect(r.body.data.evaluation.status).toBe("NOT_SUBMITTED");
  });
  it("if the graph fails, AgentShield falls back to the direct SERV call and records why", async () => {
    mockFetch(async (url) => url.endsWith("/v1/responses") ? resp(500, "graph down") : resp(200, chatBody(approve)));
    const r = await request(app).post("/api/v1/actions/analyze").set(U()).send(action(10));
    expect(r.status).toBe(201); expect(r.body.data.serv.graph).toBeNull(); expect(r.body.data.serv.provider).toBe("serv");
    const a = (await request(app).get(`/api/v1/actions/${r.body.data.action.id}/trace`).set(U())).body.data.assessment;
    expect(a.rawResponse).toMatchObject({ via: "serv-chat" }); expect(a.rawResponse.graphFallbackReason).toMatch(/HTTP 500/);
  });
  it("if both the graph and SERV fail, the action goes to human review, never approval", async () => {
    mockFetch(async () => resp(500, "down"));
    const r = await request(app).post("/api/v1/actions/analyze").set(U()).send(action(10));
    expect(r.body.data.decision.outcome).toBe("REVIEW");
  });
  it("without a graph id, the direct SERV call is used as before", async () => {
    config.graph.actionGraphId = "";
    const f = mockFetch(async () => resp(200, chatBody(approve)));
    const r = await request(app).post("/api/v1/actions/analyze").set(U()).send(action(10));
    expect(r.body.data.serv.graph).toBeNull();
    expect(String((f as unknown as { mock: { calls: unknown[][] } }).mock.calls[0][0])).toMatch(/chat\/completions$/);
    config.graph.actionGraphId = GRAPH;
  });

  it("Integrations: status reports the graph; Test connection runs the sample and returns the run id", async () => {
    const st = await request(app).get("/api/v1/integrations/status").set(U());
    expect(st.body.data.graph).toMatchObject({ configured: true, status: "configured_unverified" });
    mockFetch(async () => resp(200, responsesBody(approve), { "x-openserv-request-id": RUN }));
    const t = await request(app).post("/api/v1/integrations/test").set(U()).send({ provider: "graph" });
    expect(t.body.data).toMatchObject({ provider: "graph", ok: true, status: "connected" });
    expect(t.body.data.detail).toContain(RUN);
    config.graph.actionGraphId = "";
    const off = await request(app).post("/api/v1/integrations/test").set(U()).send({ provider: "graph" });
    expect(off.body.data).toMatchObject({ ok: false, status: "not_configured" });
    config.graph.actionGraphId = GRAPH;
  });
});
