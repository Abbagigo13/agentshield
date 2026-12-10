import type { SecurityAssessment, ServRecommendation } from "@agentshield/shared";
import { z } from "zod";
import { config, graphApiKey, graphConfigured } from "./config.js";
import { fetchJson } from "./providers.js";
import { normPerm, redact, validAuthorizationEvidence } from "./security.js";

/** SERV Graph Sharding adapter. The "AgentShield Action Guard" graph is built in the OpenServ console
 *  (script -> decision -> agent -> script) and saved under a public gr_ id. We call it through the Responses API:
 *  POST {SERV_BASE_URL}/v1/responses { model: "gr_...", instructions: "<input JSON>" }.
 *  The graph analyzes; AgentShield's own code still enforces policy and makes the final decision. */

export interface PayloadRecord { path: (string | number)[]; value: string | number | boolean }
export interface GraphInput {
  action: { type: string; authorizationValid: boolean; reasoning: string | null; payload: PayloadRecord[] };
  policy: { permissions: string[]; spendingLimitUsd: number; priorSpentUsd: number; allowedDestinations: string[] };
}

const MAX_RECORDS = 200, MAX_DEPTH = 8, MAX_STRING = 500, MAX_REASONING = 2000;

/** The graph's input schema takes the payload as flat {path, value} records of primitives. */
export function flattenPayload(value: unknown): PayloadRecord[] {
  const out: PayloadRecord[] = [];
  const walk = (v: unknown, path: (string | number)[], depth: number) => {
    if (out.length >= MAX_RECORDS || depth > MAX_DEPTH || v === null || v === undefined) return;
    if (typeof v === "string") out.push({ path, value: v.length > MAX_STRING ? v.slice(0, MAX_STRING) : v });
    else if (typeof v === "number") { if (Number.isFinite(v)) out.push({ path, value: v }); }
    else if (typeof v === "boolean") out.push({ path, value: v });
    else if (Array.isArray(v)) v.forEach((x, i) => walk(x, [...path, i], depth + 1));
    else if (typeof v === "object") for (const [k, x] of Object.entries(v as Record<string, unknown>)) walk(x, [...path, k], depth + 1);
  };
  walk(value, [], 0);
  return out;
}

export function buildGraphInput(i: {
  actionType: string; payload: unknown; reasoning?: string | null; authorizationEvidence?: string | null;
  policy: { permissions: string[]; spendingLimitUsd: number; priorSpentUsd: number; allowedDestinations: string[] };
}): GraphInput {
  const reasoning = i.reasoning ? String(redact(i.reasoning)).slice(0, MAX_REASONING) : null;
  return {
    action: {
      type: normPerm(i.actionType),
      // Computed here so the raw signature never leaves AgentShield.
      authorizationValid: validAuthorizationEvidence(i.authorizationEvidence ?? undefined),
      reasoning,
      payload: flattenPayload(redact(i.payload ?? {})),
    },
    policy: { permissions: [...new Set(i.policy.permissions.map(normPerm).filter(Boolean))], spendingLimitUsd: i.policy.spendingLimitUsd, priorSpentUsd: i.policy.priorSpentUsd, allowedDestinations: i.policy.allowedDestinations },
  };
}

const SEVERITIES = ["low", "medium", "high", "critical"] as const;
const RECS: ServRecommendation[] = ["approve", "review", "block", "revise"];
const outputSchema = z.object({
  threatDetected: z.boolean().optional(),
  threats: z.array(z.object({ category: z.string(), severity: z.string(), explanation: z.string().optional(), evidence: z.array(z.unknown()).optional() })).default([]),
  policyViolations: z.array(z.string()).default([]),
  riskScore: z.coerce.number(),
  recommendation: z.string(),
});

function responseText(body: unknown): string {
  const b = (body && typeof body === "object" ? body : {}) as Record<string, unknown>;
  if (typeof b.output_text === "string" && b.output_text) return b.output_text;
  const output = Array.isArray(b.output) ? b.output : [];
  return output
    .filter((o): o is { type: string; role?: string; content?: unknown } => Boolean(o) && typeof o === "object" && (o as { type?: string }).type === "message" && (o as { role?: string }).role !== "user")
    .flatMap((o) => (Array.isArray(o.content) ? o.content : []))
    .filter((c): c is { type: string; text?: string } => Boolean(c) && typeof c === "object" && (c as { type?: string }).type === "output_text")
    .map((c) => c.text ?? "").join("");
}

/** Run the saved graph for one action and normalize its answer into AgentShield's assessment shape.
 *  Anything malformed throws (the caller falls back to the direct SERV call, then to human review). */
export async function graphAssess(input: GraphInput): Promise<SecurityAssessment> {
  if (!graphConfigured()) throw new Error("SERV Graph Sharding is not configured (SERV_ACTION_GRAPH_ID and a key)");
  const graphId = config.graph.actionGraphId, started = Date.now();
  const { status, body, requestId } = await fetchJson(`${config.serv.baseUrl}/v1/responses`, {
    method: "POST",
    headers: { Authorization: `Bearer ${graphApiKey()}`, "Content-Type": "application/json" },
    body: JSON.stringify({ model: graphId, instructions: JSON.stringify(input) }),
  }, config.graph.timeoutMs);
  if (status === 401 || status === 403) throw new Error(`SERV graph rejected the API key (HTTP ${status}); the key must belong to the workspace that owns the graph`);
  if (status < 200 || status >= 300) throw new Error(`SERV graph HTTP ${status}`);
  const bodyStatus = (body as { status?: unknown } | null)?.status;
  if (typeof bodyStatus === "string" && bodyStatus !== "completed") throw new Error(`SERV graph run ${bodyStatus}`);
  const text = responseText(body).trim().replace(/^```(?:json)?\s*/i, "").replace(/\s*```$/, "");
  if (!text) throw new Error("SERV graph returned no assessment");
  let json: unknown;
  try { json = JSON.parse(text); } catch { throw new Error("SERV graph returned invalid JSON"); }
  const out = outputSchema.parse(json);
  const recommendation = out.recommendation.trim().toLowerCase() as ServRecommendation;
  if (!RECS.includes(recommendation)) throw new Error(`SERV graph returned an unknown recommendation "${out.recommendation}"`);
  const threats = out.threats.map((t) => {
    const sev = t.severity.trim().toLowerCase();
    return {
      category: t.category,
      // Unknown severities fail closed to "high".
      severity: ((SEVERITIES as readonly string[]).includes(sev) ? sev : "high") as (typeof SEVERITIES)[number],
      explanation: t.explanation ?? "",
      evidence: (t.evidence ?? []).slice(0, 10).map((e) => String(e).slice(0, 200)),
    };
  });
  const runId = requestId ?? (typeof (body as { id?: unknown } | null)?.id === "string" ? String((body as { id: string }).id) : null);
  return {
    requestId: runId ?? `graph-${started}`,
    threatDetected: out.threatDetected ?? threats.length > 0,
    threats,
    policyViolations: out.policyViolations,
    riskScore: Math.max(0, Math.min(100, out.riskScore)),
    recommendation,
    provider: "serv",
    graph: { graphId, runId },
    model: graphId,
    latencyMs: Date.now() - started,
    raw: body,
  };
}

/** A fixed, harmless sample used by Integrations -> Test connection (a clean 10 USDC payment). */
export const SAMPLE_GRAPH_INPUT: GraphInput = buildGraphInput({
  actionType: "payment.transfer",
  payload: { amountUsd: 10, destination: "vendor-payroll" },
  reasoning: "Scheduled vendor payment within policy.",
  authorizationEvidence: "sig:" + "a".repeat(24),
  policy: { permissions: ["payment.transfer"], spendingLimitUsd: 100, priorSpentUsd: 0, allowedDestinations: ["vendor-payroll"] },
});
