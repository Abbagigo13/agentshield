// Railway start command (node scripts/start.mjs). Postgres can restart or be briefly unreachable independently of
// this service, so wait for it - instead of crashing and burning restart retries - then migrate and start the API.
// (Plain Node on purpose: unlike a shell script it is unaffected by Windows line endings.)
import { spawnSync } from "node:child_process";

const max = Number(process.env.DB_WAIT_RETRIES ?? 60);
const sleepSeconds = Number(process.env.DB_WAIT_SLEEP ?? 5);
const wait = (s) => new Promise((resolve) => setTimeout(resolve, s * 1000));

for (let attempt = 1; ; attempt++) {
  const r = spawnSync("npx", ["prisma", "migrate", "deploy"], { stdio: "inherit", shell: process.platform === "win32" });
  if (r.status === 0) break;
  if (attempt >= max) {
    console.error(`[agentshield] database still unreachable after ${attempt} attempts; exiting so Railway restarts the service`);
    process.exit(1);
  }
  console.log(`[agentshield] database not ready (attempt ${attempt}/${max}); retrying in ${sleepSeconds}s`);
  await wait(sleepSeconds);
}

await import("../apps/api/dist/index.js");
