import dotenv from "dotenv";
import express, { NextFunction, Request, Response } from "express";
import {
  batchValidateAndCheck,
  deriveMultipleAddresses,
  generateMnemonic,
  validateMnemonicFormat,
} from "../crypto/mnemonic";
import {
  generateAndCheckRandom,
  recoverMissingWords,
  substitutionAttack,
} from "../crypto/recovery";
import { sanitizeTargetAddresses } from "../crypto/validation";
import { getScannerEngine } from "../scanner/engine";

dotenv.config();

type RequestBody = Record<string, unknown>;
type AsyncRoute = (
  req: Request<Record<string, string>, unknown, RequestBody>,
  res: Response,
) => Promise<void>;

const app = express();
const apiPrefix = "/api/v1";
const validWordCounts = new Set([12, 15, 18, 21, 24]);

app.disable("x-powered-by");
app.use(express.json({ limit: "1mb" }));

class HttpError extends Error {
  constructor(
    public statusCode: number,
    message: string,
  ) {
    super(message);
  }
}

function parseInteger(
  value: unknown,
  fallback: number,
  options: { min?: number; max?: number } = {},
): number {
  const parsed =
    typeof value === "number"
      ? value
      : typeof value === "string"
        ? Number.parseInt(value, 10)
        : fallback;

  if (!Number.isFinite(parsed)) return fallback;

  const min = options.min ?? Number.MIN_SAFE_INTEGER;
  const max = options.max ?? Number.MAX_SAFE_INTEGER;
  return Math.max(min, Math.min(max, Math.floor(parsed)));
}

function parseWordCount(value: unknown, fallback = 24): 12 | 15 | 18 | 21 | 24 {
  const wordCount = parseInteger(value, fallback);
  if (!validWordCounts.has(wordCount)) {
    throw new HttpError(400, "wordCount must be 12, 15, 18, 21, or 24.");
  }
  return wordCount as 12 | 15 | 18 | 21 | 24;
}

function parseMnemonic(value: unknown): string[] {
  if (Array.isArray(value)) {
    const words = value.map((word) => String(word).trim()).filter(Boolean);
    if (words.length > 0) return words;
  }

  if (typeof value === "string") {
    const words = value.trim().split(/\s+/).filter(Boolean);
    if (words.length > 0) return words;
  }

  throw new HttpError(
    400,
    "mnemonic must be a space-separated string or string array.",
  );
}

function parseStringArray(value: unknown, fieldName: string): string[] {
  if (Array.isArray(value)) {
    return value.map((item) => String(item).trim()).filter(Boolean);
  }

  if (typeof value === "string") {
    return value
      .split(/[,\n]/)
      .map((item) => item.trim())
      .filter(Boolean);
  }

  throw new HttpError(
    400,
    `${fieldName} must be a string array or comma-separated string.`,
  );
}

function parseTargetAddresses(body: RequestBody): string[] {
  if (body.targetAddresses !== undefined) {
    return parseStringArray(body.targetAddresses, "targetAddresses");
  }

  if (body.addresses !== undefined) {
    return parseStringArray(body.addresses, "addresses");
  }

  const envTargets = process.env.TARGET_ADDRESSES?.trim();
  if (envTargets) {
    return parseStringArray(envTargets, "TARGET_ADDRESSES");
  }

  throw new HttpError(400, "targetAddresses is required.");
}

function parseWordArray(value: unknown, fieldName: string): string[] {
  if (Array.isArray(value)) {
    const words = value.map((word) => String(word).trim()).filter(Boolean);
    if (words.length > 0) return words;
  }

  if (typeof value === "string") {
    const words = value
      .split(/[,\s]+/)
      .map((word) => word.trim())
      .filter(Boolean);
    if (words.length > 0) return words;
  }

  throw new HttpError(400, `${fieldName} must contain at least one word.`);
}

function parseIndexArray(value: unknown): number[] {
  const rawValues = Array.isArray(value)
    ? value
    : typeof value === "string"
      ? value.split(",")
      : [];

  const indices = rawValues
    .map((index) => Number.parseInt(String(index).trim(), 10))
    .filter((index) => Number.isInteger(index));

  if (indices.length === 0) {
    throw new HttpError(400, "missingIndices must contain at least one index.");
  }

  return indices;
}

function asyncRoute(handler: AsyncRoute) {
  return (
    req: Request<Record<string, string>, unknown, RequestBody>,
    res: Response,
    next: NextFunction,
  ) => {
    handler(req, res).catch(next);
  };
}

interface RateLimitBucket {
  count: number;
  resetAt: number;
}

const rateLimitBuckets = new Map<string, RateLimitBucket>();
const rateLimitPerMinute = parseInteger(process.env.RATE_LIMIT_PER_MINUTE, 30, {
  min: 1,
});

function rateLimitMiddleware(req: Request, res: Response, next: NextFunction) {
  const now = Date.now();
  const clientKey = req.ip || req.socket.remoteAddress || "unknown";
  const existing = rateLimitBuckets.get(clientKey);
  const bucket =
    existing && existing.resetAt > now
      ? existing
      : { count: 0, resetAt: now + 60_000 };

  bucket.count += 1;
  rateLimitBuckets.set(clientKey, bucket);

  res.setHeader("X-RateLimit-Limit", String(rateLimitPerMinute));
  res.setHeader(
    "X-RateLimit-Remaining",
    String(Math.max(0, rateLimitPerMinute - bucket.count)),
  );
  res.setHeader("X-RateLimit-Reset", String(Math.ceil(bucket.resetAt / 1000)));

  if (bucket.count > rateLimitPerMinute) {
    res.status(429).json({ error: "Rate limit exceeded." });
    return;
  }

  next();
}

const configuredApiKey = process.env.API_KEY?.trim();
const apiKeyRequired = Boolean(
  configuredApiKey && configuredApiKey !== "your_secure_api_key_here",
);

function apiKeyMiddleware(req: Request, res: Response, next: NextFunction) {
  if (!apiKeyRequired) {
    next();
    return;
  }

  if (req.header("x-api-key") !== configuredApiKey) {
    res.status(401).json({ error: "Missing or invalid x-api-key header." });
    return;
  }

  next();
}

// ---------------------------------------------------------------------------
// Health check
// ---------------------------------------------------------------------------

app.get("/health", (_req, res) => {
  const scanner = getScannerEngine();
  res.json({
    ok: true,
    service: "ton-security-research-toolkit",
    uptimeSeconds: Math.round(process.uptime()),
    timestamp: new Date().toISOString(),
    scanner: scanner ? scanner.getStats().status : "disabled",
  });
});

// ---------------------------------------------------------------------------
// Scanner control endpoints (no rate limit / API key — internal use)
// ---------------------------------------------------------------------------

app.post("/scanner/start", (_req, res) => {
  const scanner = getScannerEngine();
  if (!scanner) {
    res.status(503).json({ error: "Scanner engine not initialized." });
    return;
  }
  scanner.start();
  res.json({ ok: true, status: scanner.getStats().status });
});

app.post("/scanner/stop", async (_req, res) => {
  const scanner = getScannerEngine();
  if (!scanner) {
    res.status(503).json({ error: "Scanner engine not initialized." });
    return;
  }
  await scanner.stop();
  res.json({ ok: true, status: scanner.getStats().status });
});

app.post("/scanner/pause", (_req, res) => {
  const scanner = getScannerEngine();
  if (!scanner) {
    res.status(503).json({ error: "Scanner engine not initialized." });
    return;
  }
  scanner.pause();
  res.json({ ok: true, status: scanner.getStats().status });
});

app.post("/scanner/resume", (_req, res) => {
  const scanner = getScannerEngine();
  if (!scanner) {
    res.status(503).json({ error: "Scanner engine not initialized." });
    return;
  }
  scanner.resume();
  res.json({ ok: true, status: scanner.getStats().status });
});

app.get("/scanner/status", (_req, res) => {
  const scanner = getScannerEngine();
  if (!scanner) {
    res.json({ enabled: false, scanner: null });
    return;
  }
  res.json({ enabled: true, scanner: scanner.getStats() });
});

app.get("/scanner/found", (_req, res) => {
  const scanner = getScannerEngine();
  if (!scanner) {
    res.json({ enabled: false, wallets: [] });
    return;
  }
  const wallets = scanner.getFoundWallets();
  res.json({
    enabled: true,
    totalFound: wallets.length,
    wallets: wallets.map((w) => ({
      address: w.address,
      balanceNanotons: w.balanceNanotons,
      hasTransactions: w.hasTransactions,
      transactionCount: w.transactionCount,
      foundAt: w.foundAt,
      scannerRunId: w.scannerRunId,
    })),
  });
});

// ---------------------------------------------------------------------------
// API v1 routes (rate-limited, optionally API-key gated)
// ---------------------------------------------------------------------------

app.use(apiPrefix, rateLimitMiddleware, apiKeyMiddleware);

app.get(`${apiPrefix}/info`, (_req, res) => {
  res.json({
    service: "TON Security Research Toolkit",
    endpoints: [
      "POST /generate",
      "POST /validate",
      "POST /derive",
      "POST /scan",
      "POST /check",
      "POST /batch-check",
      "POST /recover-missing",
      "POST /substitute",
      "POST /random-check",
      "POST /check-chain",
    ],
    scannerEndpoints: [
      "POST /scanner/start",
      "POST /scanner/stop",
      "POST /scanner/pause",
      "POST /scanner/resume",
      "GET  /scanner/status",
      "GET  /scanner/found",
    ],
    rateLimitPerMinute,
    apiKeyRequired,
  });
});

app.post(
  `${apiPrefix}/generate`,
  asyncRoute(async (req, res) => {
    const wordCount = parseWordCount(req.body.wordCount, 24);
    const mnemonic = await generateMnemonic(wordCount);
    res.json({ mnemonic, phrase: mnemonic.join(" "), wordCount });
  }),
);

app.post(
  `${apiPrefix}/validate`,
  asyncRoute(async (req, res) => {
    const mnemonic = parseMnemonic(req.body.mnemonic);
    const validation = await validateMnemonicFormat(mnemonic);
    res.json({ mnemonicLength: mnemonic.length, ...validation });
  }),
);

app.post(
  `${apiPrefix}/derive`,
  asyncRoute(async (req, res) => {
    const mnemonic = parseMnemonic(req.body.mnemonic);
    const workchain = parseInteger(req.body.workchain, 0);
    const validation = await validateMnemonicFormat(mnemonic);
    if (!validation.isValid) {
      throw new HttpError(400, validation.reason ?? "Invalid mnemonic.");
    }

    const [derived] = await deriveMultipleAddresses(mnemonic, 0, 1, workchain);
    res.json({
      address: derived.address,
      publicKey: derived.publicKey,
      derivationPath: derived.derivationPath,
      workchain,
    });
  }),
);

app.post(
  `${apiPrefix}/scan`,
  asyncRoute(async (req, res) => {
    const mnemonic = parseMnemonic(req.body.mnemonic);
    const startIndex = parseInteger(req.body.startIndex, 0, { min: 0 });
    const depth = parseInteger(
      req.body.depth,
      parseInteger(process.env.DERIVATION_DEPTH, 10, { min: 1, max: 100 }),
      { min: 1, max: 100 },
    );
    const workchain = parseInteger(req.body.workchain, 0);
    const validation = await validateMnemonicFormat(mnemonic);
    if (!validation.isValid) {
      throw new HttpError(400, validation.reason ?? "Invalid mnemonic.");
    }

    const derivations = await deriveMultipleAddresses(
      mnemonic,
      startIndex,
      depth,
      workchain,
    );
    res.json({ count: derivations.length, derivations });
  }),
);

app.post(
  `${apiPrefix}/check`,
  asyncRoute(async (req, res) => {
    const mnemonic = parseMnemonic(req.body.mnemonic);
    const targetAddresses = parseTargetAddresses(req.body);
    const depth = parseInteger(req.body.depth, 5, { min: 1, max: 100 });
    const validation = await validateMnemonicFormat(mnemonic);
    if (!validation.isValid) {
      throw new HttpError(400, validation.reason ?? "Invalid mnemonic.");
    }

    const result = await batchValidateAndCheck(
      [mnemonic],
      targetAddresses,
      depth,
    );
    res.json({
      found: result.length > 0,
      targetCount: targetAddresses.length,
      result: result[0] ?? { mnemonic, matches: [] },
    });
  }),
);

app.post(
  `${apiPrefix}/batch-check`,
  asyncRoute(async (req, res) => {
    if (!Array.isArray(req.body.mnemonics)) {
      throw new HttpError(400, "mnemonics must be an array.");
    }

    const mnemonics = req.body.mnemonics.map((mnemonic) =>
      parseMnemonic(mnemonic),
    );
    const targetAddresses = parseTargetAddresses(req.body);
    const depth = parseInteger(req.body.depth, 5, { min: 1, max: 100 });
    const result = await batchValidateAndCheck(
      mnemonics,
      targetAddresses,
      depth,
    );

    res.json({
      checked: mnemonics.length,
      matches: result,
      found: result.length > 0,
    });
  }),
);

app.post(
  `${apiPrefix}/recover-missing`,
  asyncRoute(async (req, res) => {
    const targetAddresses = parseTargetAddresses(req.body);
    const knownWords = parseWordArray(req.body.knownWords, "knownWords");
    const missingIndices = parseIndexArray(req.body.missingIndices);
    const wordlist =
      req.body.wordlist === undefined
        ? undefined
        : parseWordArray(req.body.wordlist, "wordlist");
    const result = await recoverMissingWords({
      knownWords,
      missingIndices,
      targetAddresses,
      totalWords:
        req.body.totalWords === undefined
          ? undefined
          : parseWordCount(req.body.totalWords),
      depth: parseInteger(req.body.depth, 5, { min: 1, max: 100 }),
      workchain: parseInteger(req.body.workchain, 0),
      wordlist,
      maxCandidates: parseInteger(req.body.maxCandidates, 100_000, { min: 1 }),
      stopOnFirst: req.body.stopOnFirst !== false,
    });

    res.json(result);
  }),
);

app.post(
  `${apiPrefix}/substitute`,
  asyncRoute(async (req, res) => {
    const mnemonic = parseMnemonic(req.body.mnemonic);
    const targetAddresses = parseTargetAddresses(req.body);
    const wordlist =
      req.body.wordlist === undefined
        ? undefined
        : parseWordArray(req.body.wordlist, "wordlist");
    const result = await substitutionAttack(
      mnemonic,
      targetAddresses,
      wordlist,
      parseInteger(req.body.maxSubstitutions, 1, { min: 1, max: 2 }),
      {
        depth: parseInteger(req.body.depth, 5, { min: 1, max: 100 }),
        workchain: parseInteger(req.body.workchain, 0),
        maxCandidates: parseInteger(req.body.maxCandidates, 100_000, {
          min: 1,
        }),
        stopOnFirst: req.body.stopOnFirst !== false,
      },
    );

    res.json(result);
  }),
);

app.post(
  `${apiPrefix}/random-check`,
  asyncRoute(async (req, res) => {
    const targetAddresses = parseTargetAddresses(req.body);
    const result = await generateAndCheckRandom(
      targetAddresses,
      parseInteger(req.body.iterations, 100, { min: 1, max: 10_000 }),
      {
        wordCount: parseWordCount(req.body.wordCount, 24),
        depth: parseInteger(req.body.depth, 1, { min: 1, max: 100 }),
        workchain: parseInteger(req.body.workchain, 0),
        stopOnFirst: req.body.stopOnFirst !== false,
      },
    );

    res.json(result);
  }),
);

app.post(
  `${apiPrefix}/check-chain`,
  asyncRoute(async (req, res) => {
    const mnemonic = parseMnemonic(req.body.mnemonic);
    const validation = await validateMnemonicFormat(mnemonic);
    if (!validation.isValid) {
      throw new HttpError(400, validation.reason ?? "Invalid mnemonic.");
    }

    const { TonChainClient } = await import("../crypto/chain");
    const endpoint =
      typeof req.body.endpoint === "string" ? req.body.endpoint : undefined;
    const apiKey =
      typeof req.body.apiKey === "string" ? req.body.apiKey : undefined;

    const client = new TonChainClient({ endpoint, apiKey });
    await client.initialize();

    const [derived] = await deriveMultipleAddresses(
      mnemonic,
      0,
      1,
      parseInteger(req.body.workchain, 0),
    );
    const walletState = await client.getWalletState(derived.address);

    let transactionCount: number | null = null;
    const shouldCheckTxs = req.body.checkTransactions !== false;
    if (shouldCheckTxs) {
      transactionCount = await client.getTransactionCount(derived.address);
    }

    const chainStats = client.getStats();

    res.json({
      address: derived.address,
      publicKey: derived.publicKey,
      derivationPath: derived.derivationPath,
      walletState,
      transactionCount,
      chainStats,
    });
  }),
);

app.post(
  `${apiPrefix}/targets/validate`,
  asyncRoute(async (req, res) => {
    const targetAddresses = parseTargetAddresses(req.body);
    const result = sanitizeTargetAddresses(targetAddresses);
    res.json({
      valid: result.valid,
      invalid: result.invalid,
      validCount: result.valid.length,
      invalidCount: result.invalid.length,
    });
  }),
);

app.use((req, res) => {
  res.status(404).json({ error: `Route not found: ${req.method} ${req.path}` });
});

app.use((error: Error, _req: Request, res: Response, _next: NextFunction) => {
  const statusCode = error instanceof HttpError ? error.statusCode : 500;
  const message = statusCode === 500 ? "Internal server error." : error.message;

  if (statusCode === 500) {
    console.error(error);
  }

  res.status(statusCode).json({ error: message });
});

const port = parseInteger(process.env.PORT, 3000, { min: 1, max: 65_535 });
const host = process.env.HOST || "0.0.0.0";

const server = app.listen(port, host, () => {
  console.log(`TON Security Research Toolkit API listening on ${host}:${port}`);
});

process.on("SIGTERM", () => {
  server.close(() => process.exit(0));
});

process.on("SIGINT", () => {
  server.close(() => process.exit(0));
});

export { app, server };
