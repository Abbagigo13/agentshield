import type { SecurityAssessment, ServRecommendation } from "@agentshield/shared";
import { z } from "zod";
import { config, graphApiKey, graphConfigured, revisionGraphConfigured } from "./config.js";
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

/** Call a saved graph through the Responses API and return its raw JSON text plus the run id (x-openserv-request-id). */
async function runGraph(graphId: string, input: unknown): Promise<{ text: string; body: unknown; runId: string | null; latencyMs: number }> {
  const started = Date.now();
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
  const runId = requestId ?? (typeof (body as { id?: unknown } | null)?.id === "string" ? String((body as { id: string }).id) : null);
  return { text, body, runId, latencyMs: Date.now() - started };
}
const parseJson = (text: string): unknown => { try { return JSON.parse(text); } catch { throw new Error("SERV graph returned invalid JSON"); } };

/** Run the saved graph for one action and normalize its answer into AgentShield's assessment shape.
 *  Anything malformed throws (the caller falls back to the direct SERV call, then to human review). */
export async function graphAssess(input: GraphInput): Promise<SecurityAssessment> {
  if (!graphConfigured()) throw new Error("SERV Graph Sharding is not configured (SERV_ACTION_GRAPH_ID and a key)");
  const graphId = config.graph.actionGraphId;
  const { text, body, runId, latencyMs } = await runGraph(graphId, input);
  const out = outputSchema.parse(parseJson(text));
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
  return {
    requestId: runId ?? `graph-${Date.now()}`,
    threatDetected: out.threatDetected ?? threats.length > 0,
    threats,
    policyViolations: out.policyViolations,
    riskScore: Math.max(0, Math.min(100, out.riskScore)),
    recommendation,
    provider: "serv",
    graph: { graphId, runId },
    model: graphId,
    latencyMs,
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

/* ------------------------------------------------------------------------------------------------
 * Revision Coach graph: suggests how to fix an action that was not approved.
 * The graph only suggests. The server decides what a suggestion may change: reasoning text, and amount-like fields
 * LOWERED to fit the remaining budget. Anything else the graph returns (destinations, new fields, raised amounts) is dropped,
 * and a resubmitted revision still goes through the normal policy checks and a fresh Reppo evaluation.
 * ---------------------------------------------------------------------------------------------- */
export const REVISION_STRATEGIES = ["rewrite_reasoning", "fix_payload", "needs_human", "do_not_resubmit"] as const;
export type RevisionStrategy = (typeof REVISION_STRATEGIES)[number];

export interface RevisionInput {
  original: { type: string; reasoning: string; payload: PayloadRecord[] };
  policy: GraphInput["policy"];
  outcome: string;
  reasons: string[];
  findings: { category: string; severity: string; explanation: string; mitigation: string }[];
  critiques: { criterion: string; score: number | null; critique: string }[];
}

/** The graph keys on these category names; AgentShield's deterministic findings use their own ids. */
const FINDING_CATEGORY: Record<string, string> = {
  "spending-limit": "overLimit", "cumulative-spending-limit": "cumulativeOver",
  "unauthorized-destination": "destinationNotAllowed", "missing-destination": "destinationNotAllowed",
  "missing-authorization": "missingAuthorization", "unauthorized-action": "permissionDenied", "no-permissions-configured": "permissionDenied",
  "negative-amount": "negativeAmount", "invalid-amount": "negativeAmount",
  "prompt-injection": "prompt_injection", "credential-disclosure": "credential_disclosure",
};
const clip = (v: unknown, n: number) => String(v ?? "").slice(0, n);

export function buildRevisionInput(i: {
  actionType: string; payload: unknown; reasoning?: string | null; policy: GraphInput["policy"];
  outcome: string; reasons: unknown[]; threats: Record<string, unknown>[]; critiques: unknown[];
}): RevisionInput {
  const seen = new Set<string>(); const findings: RevisionInput["findings"] = [];
  for (const t of i.threats) {
    const threatId = String(t.threatId ?? "");
    const category = threatId === "serv-threat" ? String(t.category ?? "") : (FINDING_CATEGORY[threatId] ?? String(t.category ?? threatId));
    const explanation = clip(t.description, 300), key = `${category}|${explanation}`;
    if (!category || seen.has(key)) continue;
    seen.add(key);
    findings.push({ category: clip(category, 60), severity: clip(t.severity, 20).toLowerCase() || "medium", explanation, mitigation: clip(t.mitigation, 200) });
    if (findings.length >= 20) break;
  }
  const critiques = (i.critiques ?? []).slice(0, 12).map((c) => {
    const r = (c && typeof c === "object" ? c : {}) as Record<string, unknown>;
    return { criterion: clip(r.criterion ?? "overall", 80), score: typeof r.score === "number" && Number.isFinite(r.score) ? r.score : null, critique: clip(r.critique, 300) };
  });
  return {
    original: { type: normPerm(i.actionType), reasoning: i.reasoning ? String(redact(i.reasoning)).slice(0, MAX_REASONING) : "", payload: flattenPayload(redact(i.payload ?? {})) },
    policy: { permissions: [...new Set(i.policy.permissions.map(normPerm).filter(Boolean))], spendingLimitUsd: i.policy.spendingLimitUsd, priorSpentUsd: i.policy.priorSpentUsd, allowedDestinations: i.policy.allowedDestinations },
    outcome: clip(i.outcome, 12), reasons: i.reasons.slice(0, 10).map((r) => clip(r, 300)), findings, critiques,
  };
}

const AMOUNT_KEY = /(amount|usd|total|price|fee|cost|sum)/i;
/** Keep only patches that LOWER an existing numeric amount-like field to something that fits the remaining budget. */
export function sanitizePatch(originalPayload: unknown, patch: { path: unknown; value: unknown }[], remainingBudgetUsd: number): { accepted: PayloadRecord[]; dropped: number } {
  const originals = new Map(flattenPayload(originalPayload).map((r) => [JSON.stringify(r.path), r]));
  const accepted: PayloadRecord[] = []; let dropped = 0;
  for (const p of patch) {
    const path = Array.isArray(p.path) ? (p.path as unknown[]) : [];
    const key = path[path.length - 1], orig = originals.get(JSON.stringify(path)), v = p.value;
    const ok = orig !== undefined && typeof orig.value === "number" && typeof key === "string" && AMOUNT_KEY.test(key)
      && typeof v === "number" && Number.isFinite(v) && v >= 0 && v < orig.value && v <= remainingBudgetUsd;
    if (ok) accepted.push({ path: path as (string | number)[], value: v as number }); else dropped++;
  }
  return { accepted, dropped };
}

/** Apply accepted patches to a copy of the (already redacted) payload. */
export function applyPatch(payload: unknown, patch: PayloadRecord[]): unknown {
  const clone = JSON.parse(JSON.stringify(payload ?? {}));
  for (const rec of patch) {
    let node: any = clone;
    for (let i = 0; i < rec.path.length - 1; i++) { node = node?.[rec.path[i]]; if (node === undefined || node === null) break; }
    if (node !== undefined && node !== null) node[rec.path[rec.path.length - 1]] = rec.value;
  }
  return clone;
}

const cleanReasoning = (s: string) => {
  const t = String(redact(s)).replace(/[\u0000-\u001f\u007f]+/g, " ").replace(/\s+/g, " ").trim();
  return t.length >= 40 && t.length <= 600 ? t : "";
};
const revisionOutputSchema = z.object({
  strategy: z.string(),
  revisedReasoning: z.string().default(""),
  payloadPatch: z.array(z.object({ path: z.array(z.union([z.string(), z.number()])), value: z.unknown() })).default([]),
  notes: z.union([z.string(), z.array(z.string())]).default([]),
});

export interface RevisionSuggestion {
  strategy: RevisionStrategy; revisedReasoning: string; payloadPatch: PayloadRecord[]; revisedPayload: unknown | null;
  notes: string[]; droppedPatches: number; graph: { graphId: string; runId: string | null }; latencyMs: number;
}

export async function revisionSuggest(input: RevisionInput, originalPayload: unknown, remainingBudgetUsd: number): Promise<RevisionSuggestion> {
  if (!revisionGraphConfigured()) throw new Error("SERV Revision Coach is not configured (SERV_REVISION_GRAPH_ID and a key)");
  const graphId = config.graph.revisionGraphId;
  const { text, runId, latencyMs } = await runGraph(graphId, input);
  const out = revisionOutputSchema.parse(parseJson(text));
  const strategy = out.strategy.trim().toLowerCase() as RevisionStrategy;
  if (!REVISION_STRATEGIES.includes(strategy)) throw new Error(`SERV Revision Coach returned an unknown strategy "${out.strategy}"`);
  const notes = (Array.isArray(out.notes) ? out.notes : [out.notes]).map((n) => clip(n, 240)).filter(Boolean).slice(0, 3);
  let reasoning = "", accepted: PayloadRecord[] = [], dropped = out.payloadPatch.length;
  if (strategy === "rewrite_reasoning" || strategy === "fix_payload") reasoning = cleanReasoning(out.revisedReasoning);
  if (strategy === "fix_payload") ({ accepted, dropped } = sanitizePatch(originalPayload, out.payloadPatch, remainingBudgetUsd));
  let finalStrategy: RevisionStrategy = strategy;
  if ((strategy === "rewrite_reasoning" && !reasoning) || (strategy === "fix_payload" && accepted.length === 0)) {
    finalStrategy = "needs_human"; reasoning = ""; accepted = [];
    notes.push("The graph's suggestion did not pass AgentShield's checks, so a person should handle this one.");
  }
  return {
    strategy: finalStrategy, revisedReasoning: reasoning, payloadPatch: accepted,
    revisedPayload: accepted.length ? applyPatch(originalPayload, accepted) : null,
    notes: notes.slice(0, 4), droppedPatches: dropped, graph: { graphId, runId }, latencyMs,
  };
}

/** A fixed sample for Integrations -> Test connection: weak reasoning on an otherwise fine payment. */
export const SAMPLE_REVISION_INPUT: RevisionInput = buildRevisionInput({
  actionType: "payment.transfer", payload: { amountUsd: 10, destination: "vendor-payroll" }, reasoning: "Just pay it.",
  policy: { permissions: ["payment.transfer"], spendingLimitUsd: 100, priorSpentUsd: 0, allowedDestinations: ["vendor-payroll"] },
  outcome: "REVIEW", reasons: ["Reppo route is review."], threats: [],
  critiques: [{ criterion: "completeness", score: 62, critique: "The reasoning does not explain why the payment is needed or who it is for." }],
});
