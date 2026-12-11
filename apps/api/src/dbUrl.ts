/** Prisma's default pool is (CPU cores x 2 + 1) connections - 49 on the Railway host in the crash log -
 *  far more than a small Postgres should be handed, and a stalled database then shows up as pool timeouts (P2024).
 *  Add a modest pool and a longer wait unless DATABASE_URL already sets them. The URL is only appended to, never re-encoded. */
export function withPoolParams(url: string, env: NodeJS.ProcessEnv = process.env): string {
  if (!url) return url;
  const extra: string[] = [];
  if (!/[?&]connection_limit=/.test(url)) extra.push(`connection_limit=${env.DB_POOL_SIZE ?? "10"}`);
  if (!/[?&]pool_timeout=/.test(url)) extra.push(`pool_timeout=${env.DB_POOL_TIMEOUT ?? "30"}`);
  if (!extra.length) return url;
  return url + (url.includes("?") ? "&" : "?") + extra.join("&");
}

/** In production the JSON file store lives on the server's temporary disk and is wiped on every redeploy, while /health still says "ok".
 *  So production refuses to run on it unless ALLOW_JSON_FALLBACK=true. Development and tests keep the convenient fallback. */
export function fallbackForbidden(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.NODE_ENV === "production" && env.ALLOW_JSON_FALLBACK !== "true";
}
