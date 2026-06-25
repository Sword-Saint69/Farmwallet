/**
 * Autonomous Scanner Engine
 *
 * Continuously generates random seed phrases, derives TON wallet addresses,
 * and checks the live blockchain for activity (balance, transactions).
 * Found wallets are persisted to disk for recovery.
 */

import { TonClient, WalletContractV4, OpenedContract } from "@ton/ton";
import { mnemonicNew, mnemonicToWalletKey } from "@ton/crypto";
import * as fs from "fs";
import * as path from "path";

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export interface ScannerConfig {
  /** TON API endpoint (e.g. https://toncenter.com/api/v2 or https://rpc.tonxapi.com) */
  tonEndpoint: string;
  /** Optional API key for the TON endpoint (some providers require it) */
  tonApiKey?: string;
  /** Mnemonic word count: 12, 15, 18, 21, or 24 (default 24 for max entropy) */
  wordCount: 12 | 15 | 18 | 21 | 24;
  /** How many seed phrases to generate before pausing (default 50) */
  batchSize: number;
  /** Milliseconds to sleep between individual address checks (default 500) */
  checkDelayMs: number;
  /** Milliseconds to sleep between batches (default 2000) */
  batchDelayMs: number;
  /** Minimum nanotons balance to count as a "hit" (default 1 = any balance) */
  minBalanceNanotons: string;
  /** Also flag wallets that have transaction history even with 0 balance */
  checkTransactions: boolean;
  /** How many recent transactions to inspect (default 1) */
  transactionDepth: number;
  /** Directory to write found-wallet results (default ./data/found) */
  outputDir: string;
  /** Max consecutive API errors before pausing scanner (default 20) */
  maxConsecutiveErrors: number;
  /** Milliseconds to back off after hitting maxConsecutiveErrors (default 60000) */
  errorBackoffMs: number;
  /** Maximum number of requests per second to the API (default 2) */
  maxRequestsPerSecond: number;
}

export interface FoundWallet {
  mnemonic: string[];
  address: string;
  balanceNanotons: string;
  hasTransactions: boolean;
  transactionCount: number;
  foundAt: string;
  scannerRunId: string;
}

export interface ScannerStats {
  status: "idle" | "running" | "paused" | "error" | "stopped";
  totalScanned: number;
  totalFound: number;
  totalApiErrors: number;
  totalApiChecks: number;
  consecutiveErrors: number;
  startedAt: string | null;
  uptimeSeconds: number;
  scansPerSecond: number;
  currentBatch: number;
  lastFoundAt: string | null;
  lastErrorAt: string | null;
  lastErrorMessage: string | null;
  config: Omit<ScannerConfig, "tonApiKey"> & { tonApiKeySet: boolean };
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function defaultConfig(): ScannerConfig {
  return {
    tonEndpoint:
      process.env.TON_ENDPOINT || "https://toncenter.com/api/v2/jsonRPC",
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
  };
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function generateRunId(): string {
  const ts = Date.now().toString(36);
  const rand = Math.random().toString(36).slice(2, 8);
  return `run_${ts}_${rand}`;
}

// ---------------------------------------------------------------------------
// Rate Limiter
// ---------------------------------------------------------------------------

class RateLimiter {
  private timestamps: number[] = [];

  constructor(private maxPerSecond: number) {}

  async wait(): Promise<void> {
    const now = Date.now();
    this.timestamps = this.timestamps.filter((t) => now - t < 1000);
    if (this.timestamps.length >= this.maxPerSecond) {
      const oldestInWindow = this.timestamps[0];
      const waitMs = oldestInWindow + 1000 - now + 10;
      if (waitMs > 0) {
        await sleep(waitMs);
      }
      this.timestamps = this.timestamps.filter((t) => Date.now() - t < 1000);
    }
    this.timestamps.push(Date.now());
  }
}

// ---------------------------------------------------------------------------
// Result Persister
// ---------------------------------------------------------------------------

class ResultPersister {
  private writeQueue: FoundWallet[] = [];
  private flushTimer: ReturnType<typeof setInterval> | null = null;
  private flushing = false;

  constructor(private outputDir: string) {
    fs.mkdirSync(this.outputDir, { recursive: true });
  }

  enqueue(wallet: FoundWallet): void {
    this.writeQueue.push(wallet);
  }

  start(): void {
    this.flushTimer = setInterval(() => this.flush(), 5_000);
  }

  stop(): void {
    if (this.flushTimer) {
      clearInterval(this.flushTimer);
      this.flushTimer = null;
    }
    // final flush
    this.flush();
  }

  private flush(): void {
    if (this.flushing || this.writeQueue.length === 0) return;
    this.flushing = true;

    try {
      const toWrite = this.writeQueue.splice(0);
      const ts = new Date().toISOString().replace(/[:.]/g, "-");
      const filePath = path.join(this.outputDir, `found_${ts}.json`);

      const data = JSON.stringify(toWrite, null, 2);
      fs.writeFileSync(filePath, data, "utf-8");

      console.log(
        `[persister] Flushed ${toWrite.length} wallet(s) → ${filePath}`,
      );
    } catch (err) {
      console.error("[persister] Error writing results:", err);
    } finally {
      this.flushing = false;
    }
  }

  loadAllFound(): FoundWallet[] {
    const results: FoundWallet[] = [];
    try {
      const files = fs
        .readdirSync(this.outputDir)
        .filter((f) => f.startsWith("found_") && f.endsWith(".json"))
        .sort();
      for (const file of files) {
        try {
          const content = fs.readFileSync(
            path.join(this.outputDir, file),
            "utf-8",
          );
          const wallets: FoundWallet[] = JSON.parse(content);
          results.push(...wallets);
        } catch {
          // skip corrupt files
        }
      }
    } catch {
      // dir may not exist yet
    }
    return results;
  }
}

// ---------------------------------------------------------------------------
// Scanner Engine
// ---------------------------------------------------------------------------

export class ScannerEngine {
  private config: ScannerConfig;
  private client: TonClient;
  private persister: ResultPersister;
  private rateLimiter: RateLimiter;
  private runId = generateRunId();

  // state
  private _status: ScannerStats["status"] = "idle";
  private totalScanned = 0;
  private totalFound = 0;
  private totalApiErrors = 0;
  private totalApiChecks = 0;
  private consecutiveErrors = 0;
  private startedAt: Date | null = null;
  private currentBatch = 0;
  private lastFoundAt: Date | null = null;
  private lastErrorAt: Date | null = null;
  private lastErrorMessage: string | null = null;
  private scanStartTime: number = 0;
  private scanCountAtStart = 0;

  // control
  private running = false;
  private paused = false;
  private scanLoop: Promise<void> | null = null;
  private abortController = new AbortController();

  constructor(config?: Partial<ScannerConfig>) {
    this.config = { ...defaultConfig(), ...config };
    this.rateLimiter = new RateLimiter(this.config.maxRequestsPerSecond);
    this.persister = new ResultPersister(this.config.outputDir);

    this.client = new TonClient({
      endpoint: this.config.tonEndpoint,
      apiKey: this.config.tonApiKey || undefined,
      timeout: 30_000,
    });

    console.log(`[scanner] Endpoint: ${this.config.tonEndpoint}`);
    console.log(
      `[scanner] API key: ${this.config.tonApiKey ? "configured" : "not set"}`,
    );
    console.log(
      `[scanner] Word count: ${this.config.wordCount}, batch: ${this.config.batchSize}`,
    );
    console.log(
      `[scanner] Check delay: ${this.config.checkDelayMs}ms, batch delay: ${this.config.batchDelayMs}ms`,
    );
    console.log(
      `[scanner] Min balance: ${this.config.minBalanceNanotons.toString()} nanotons`,
    );
    console.log(
      `[scanner] Transaction check: ${this.config.checkTransactions}, depth: ${this.config.transactionDepth}`,
    );
    console.log(`[scanner] Output dir: ${this.config.outputDir}`);
  }

  // -------------------------------------------------------------------------
  // Lifecycle
  // -------------------------------------------------------------------------

  start(): void {
    if (this.running) {
      console.log("[scanner] Already running");
      return;
    }
    this.running = true;
    this.paused = false;
    this.startedAt = new Date();
    this.scanStartTime = Date.now();
    this.scanCountAtStart = this.totalScanned;
    this.abortController = new AbortController();
    this.persister.start();

    this._status = "running";
    console.log(`[scanner] Started — run ID: ${this.runId}`);

    this.scanLoop = this.runScanLoop();
  }

  async stop(): Promise<void> {
    if (!this.running) return;
    console.log("[scanner] Stopping...");
    this.running = false;
    this.abortController.abort();
    this._status = "stopped";

    if (this.scanLoop) {
      await this.scanLoop.catch(() => {}); // swallow abort errors
      this.scanLoop = null;
    }

    this.persister.stop();
    console.log("[scanner] Stopped");
  }

  pause(): void {
    if (!this.running || this.paused) return;
    this.paused = true;
    this._status = "paused";
    console.log("[scanner] Paused");
  }

  resume(): void {
    if (!this.running || !this.paused) return;
    this.paused = false;
    this._status = "running";
    this.consecutiveErrors = 0;
    console.log("[scanner] Resumed");
  }

  // -------------------------------------------------------------------------
  // Stats
  // -------------------------------------------------------------------------

  getStats(): ScannerStats {
    const elapsed =
      this.startedAt !== null ? (Date.now() - this.scanStartTime) / 1000 : 0;
    const scannedInRun = this.totalScanned - this.scanCountAtStart;
    const rate = elapsed > 0 ? scannedInRun / elapsed : 0;

    return {
      status: this._status,
      totalScanned: this.totalScanned,
      totalFound: this.totalFound,
      totalApiErrors: this.totalApiErrors,
      totalApiChecks: this.totalApiChecks,
      consecutiveErrors: this.consecutiveErrors,
      startedAt: this.startedAt?.toISOString() ?? null,
      uptimeSeconds: Math.round(elapsed),
      scansPerSecond: Math.round(rate * 1000) / 1000,
      currentBatch: this.currentBatch,
      lastFoundAt: this.lastFoundAt?.toISOString() ?? null,
      lastErrorAt: this.lastErrorAt?.toISOString() ?? null,
      lastErrorMessage: this.lastErrorMessage,
      config: {
        tonEndpoint: this.config.tonEndpoint,
        tonApiKeySet: !!this.config.tonApiKey,
        wordCount: this.config.wordCount,
        batchSize: this.config.batchSize,
        checkDelayMs: this.config.checkDelayMs,
        batchDelayMs: this.config.batchDelayMs,
        minBalanceNanotons: this.config.minBalanceNanotons,
        checkTransactions: this.config.checkTransactions,
        transactionDepth: this.config.transactionDepth,
        outputDir: this.config.outputDir,
        maxConsecutiveErrors: this.config.maxConsecutiveErrors,
        errorBackoffMs: this.config.errorBackoffMs,
        maxRequestsPerSecond: this.config.maxRequestsPerSecond,
      },
    };
  }

  getFoundWallets(): FoundWallet[] {
    return this.persister.loadAllFound();
  }

  // -------------------------------------------------------------------------
  // Core scan loop
  // -------------------------------------------------------------------------

  private async runScanLoop(): Promise<void> {
    try {
      while (this.running) {
        if (this.paused) {
          await sleep(1000);
          continue;
        }

        // back off on consecutive errors
        if (this.consecutiveErrors >= this.config.maxConsecutiveErrors) {
          console.warn(
            `[scanner] ${this.consecutiveErrors} consecutive errors — backing off for ${this.config.errorBackoffMs}ms`,
          );
          this._status = "error";
          await sleep(this.config.errorBackoffMs);
          this.consecutiveErrors = 0;
          this._status = "running";
        }

        await this.scanBatch();
        this.currentBatch++;

        if (this.running && !this.paused) {
          await sleep(this.config.batchDelayMs);
        }
      }
    } catch (err: any) {
      if (err?.name === "AbortError") return;
      console.error("[scanner] Fatal error in scan loop:", err);
      this._status = "error";
      this.lastErrorAt = new Date();
      this.lastErrorMessage = err?.message ?? String(err);
    }
  }

  private async scanBatch(): Promise<void> {
    const batchSize = this.config.batchSize;

    for (let i = 0; i < batchSize; i++) {
      if (!this.running || this.paused) break;

      try {
        await this.scanOne();
      } catch (err: any) {
        if (err?.name === "AbortError") throw err;
        this.totalApiErrors++;
        this.consecutiveErrors++;
        this.lastErrorAt = new Date();
        this.lastErrorMessage = err?.message ?? String(err);
        console.error(
          `[scanner] Error on scan #${this.totalScanned}: ${this.lastErrorMessage}`,
        );

        if (this.consecutiveErrors >= this.config.maxConsecutiveErrors) {
          break; // exit batch, let the main loop handle backoff
        }

        // brief pause after error before next attempt
        await sleep(Math.min(this.config.checkDelayMs * 2, 2000));
      }

      // delay between checks
      if (i < batchSize - 1 && this.running && !this.paused) {
        await sleep(this.config.checkDelayMs);
      }
    }
  }

  private async scanOne(): Promise<void> {
    // 1. Generate random mnemonic
    const mnemonic = await mnemonicNew(this.config.wordCount);

    // 2. Derive key pair and address
    const keyPair = await mnemonicToWalletKey(mnemonic);
    const wallet = WalletContractV4.create({
      publicKey: keyPair.publicKey,
      workchain: 0,
    });
    const address = wallet.address.toString({
      urlSafe: true,
      bounceable: false,
    });

    // 3. Rate-limit before API call
    await this.rateLimiter.wait();

    // 4. Check blockchain for balance
    this.totalApiChecks++;
    const contract = this.client.open(wallet);
    let balance: bigint;
    try {
      balance = await contract.getBalance();
    } catch (err: any) {
      this.totalApiErrors++;
      this.consecutiveErrors++;
      this.lastErrorAt = new Date();
      this.lastErrorMessage = err?.message ?? String(err);
      throw err;
    }

    // Reset consecutive errors on success
    this.consecutiveErrors = 0;
    this.totalScanned++;

    const hasBalance = balance >= BigInt(this.config.minBalanceNanotons);
    let hasTransactions = false;
    let transactionCount = 0;

    // 5. Optionally check transaction history
    if (hasBalance || this.config.checkTransactions) {
      try {
        await this.rateLimiter.wait();
        this.totalApiChecks++;
        const transactions = await this.client.getTransactions(wallet.address, {
          limit: this.config.transactionDepth,
        });
        transactionCount = transactions.length;
        hasTransactions = transactionCount > 0;
        this.consecutiveErrors = 0;
      } catch (err: any) {
        // Transaction check failure is non-fatal
        console.warn(
          `[scanner] Transaction check failed for ${address}: ${err?.message}`,
        );
      }
    }

    // 6. Determine if this is a hit
    const isHit = hasBalance || hasTransactions;

    if (isHit) {
      const found: FoundWallet = {
        mnemonic,
        address,
        balanceNanotons: balance.toString(),
        hasTransactions,
        transactionCount,
        foundAt: new Date().toISOString(),
        scannerRunId: this.runId,
      };

      this.totalFound++;
      this.lastFoundAt = new Date();

      console.log(
        `[scanner] ★ FOUND WALLET ★ address=${address} balance=${balance.toString()} nanotons txs=${transactionCount}`,
      );
      console.log(`[scanner] ★ MNEMONIC ★ ${mnemonic.join(" ")}`);

      this.persister.enqueue(found);
    }

    // Log progress every 100 scans
    if (this.totalScanned % 100 === 0) {
      const stats = this.getStats();
      console.log(
        `[scanner] Progress: ${stats.totalScanned} scanned, ${stats.totalFound} found, ${stats.scansPerSecond} scans/sec, batch #${stats.currentBatch}`,
      );
    }
  }
}

// ---------------------------------------------------------------------------
// Singleton for global access from API routes
// ---------------------------------------------------------------------------

let engineInstance: ScannerEngine | null = null;

export function getScannerEngine(): ScannerEngine | null {
  return engineInstance;
}

export function createScannerEngine(
  config?: Partial<ScannerConfig>,
): ScannerEngine {
  engineInstance = new ScannerEngine(config);
  return engineInstance;
}
