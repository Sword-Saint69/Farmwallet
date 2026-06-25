/**
 * TON Security Research Toolkit
 * Main entry point — starts HTTP API and autonomous scanner.
 */

import dotenv from "dotenv";
import { createScannerEngine, getScannerEngine } from "./scanner/engine";

dotenv.config();

// ---------------------------------------------------------------------------
// Start HTTP API (server.ts self-starts on import)
// ---------------------------------------------------------------------------
import "./api/server";

// ---------------------------------------------------------------------------
// Start autonomous scanner (if enabled)
// ---------------------------------------------------------------------------

const SCANNER_ENABLED = (process.env.SCANNER_ENABLED || "true") === "true";

if (SCANNER_ENABLED) {
  console.log("[main] Autonomous scanner enabled — initializing...");

  const engine = createScannerEngine({
    tonEndpoint:
      process.env.TON_ENDPOINT || "https://toncenter.com/api/v2JSONRPC",
    tonApiKey: process.env.TON_API_KEY || undefined,
    wordCount: (parseInt(process.env.WORD_COUNT || "24", 10) as any) || 24,
    batchSize: parseInt(process.env.BATCH_SIZE || "50", 10),
    checkDelayMs: parseInt(process.env.CHECK_DELAY_MS || "500", 10),
    batchDelayMs: parseInt(process.env.BATCH_DELAY_MS || "2000", 10),
    minBalanceNanotons: process.env.MIN_BALANCE_NANOTONS || "1",
    checkTransactions: (process.env.CHECK_TRANSACTIONS || "true") === "true",
    transactionDepth: parseInt(process.env.TRANSACTION_DEPTH || "1", 10),
    outputDir: process.env.OUTPUT_DIR || "./data/found",
    maxConsecutiveErrors: parseInt(
      process.env.MAX_CONSECUTIVE_ERRORS || "20",
      10,
    ),
    errorBackoffMs: parseInt(process.env.ERROR_BACKOFF_MS || "60000", 10),
    maxRequestsPerSecond: parseFloat(
      process.env.MAX_REQUESTS_PER_SECOND || "2",
    ),
  });

  engine.start();
  console.log("[main] Scanner engine started");
} else {
  console.log("[main] Autonomous scanner disabled (SCANNER_ENABLED != true)");
}

// ---------------------------------------------------------------------------
// Graceful shutdown
// ---------------------------------------------------------------------------

async function shutdown(signal: string) {
  console.log(`[main] Received ${signal}, shutting down...`);
  const scanner = getScannerEngine();
  if (scanner) {
    await scanner.stop();
  }
  process.exit(0);
}

process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));

// ---------------------------------------------------------------------------
// Unhandled error guards
// ---------------------------------------------------------------------------

process.on("uncaughtException", (err) => {
  console.error("[main] Uncaught exception:", err);
  shutdown("uncaughtException");
});

process.on("unhandledRejection", (reason) => {
  console.error("[main] Unhandled rejection:", reason);
});
