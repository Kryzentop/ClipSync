import { randomBytes } from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createClipSyncServer } from "./server.js";
import { ClipStore } from "./store.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

async function main(): Promise<void> {
  const port = parsePositiveInt(process.env.PORT, 8787);
  const host = process.env.HOST ?? "0.0.0.0";
  const dataFile =
    process.env.CLIPSYNC_DATA_FILE ?? path.resolve(__dirname, "..", "data", "clips.json");
  const webDir =
    process.env.CLIPSYNC_WEB_DIR ?? path.resolve(__dirname, "..", "..", "web");
  const corsOrigin = process.env.CLIPSYNC_CORS_ORIGIN ?? "*";
  const rateLimitMax = parsePositiveInt(process.env.CLIPSYNC_RATE_LIMIT_MAX, 120);

  let token = process.env.CLIPSYNC_TOKEN?.trim() ?? "";
  let generatedToken = false;
  if (!token) {
    token = randomBytes(24).toString("hex");
    generatedToken = true;
  }

  const store = new ClipStore(dataFile);
  await store.init();

  const { server, close } = createClipSyncServer({
    store,
    token,
    webDir,
    corsOrigin,
    rateLimitMax,
  });

  await new Promise<void>((resolve) => {
    server.listen(port, host, () => resolve());
  });

  const displayHost = host === "0.0.0.0" ? "localhost" : host;
  console.log("┌──────────────────────────────────────────────────────────┐");
  console.log("│  ClipSync — Zero-Knowledge E2E Encrypted Clipboard API   │");
  console.log("└──────────────────────────────────────────────────────────┘");
  console.log(`  Web Dashboard : http://${displayHost}:${port}/`);
  console.log(`  REST API      : http://${displayHost}:${port}/api/clips`);
  console.log(`  Health Check  : http://${displayHost}:${port}/api/health`);
  console.log(`  Vault Storage : ${store.storagePath}`);
  if (generatedToken) {
    console.log("  [!] CLIPSYNC_TOKEN was not set. Generated ephemeral API token:");
    console.log(`      CLIPSYNC_TOKEN=${token}`);
  } else {
    console.log("  API Auth      : Bearer token loaded from CLIPSYNC_TOKEN");
  }

  let shuttingDown = false;
  const shutdown = async (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`\nReceived ${signal}. Shutting down ClipSync server...`);
    await close();
    process.exit(0);
  };

  process.on("SIGINT", () => void shutdown("SIGINT"));
  process.on("SIGTERM", () => void shutdown("SIGTERM"));
}

function parsePositiveInt(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

main().catch((err: unknown) => {
  console.error("Failed to start ClipSync server:", err);
  process.exit(1);
});
