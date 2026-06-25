/**
 * Scanner Types
 *
 * Type definitions for the autonomous TON wallet scanner engine.
 */

export type ScannerPhase =
  | "idle"
  | "initializing"
  | "running"
  | "paused"
  | "stopped"
  | "error";

export interface WalletHit {
  mnemonic: string[];
  address: string;
  publicKey: string;
  balance: string;
  transactionCount: number;
  lastActivity?: string;
  derivationPath: string;
  workchain: number;
  foundAt: string;
}

export interface ScannerStats {
  totalAttempts: number;
  totalHits: number;
  attemptsSinceLastHit: number;
  startTime: string | null;
  lastAttemptAt: string | null;
  lastHitAt: string | null;
  totalRunTimeMs: number;
  requestsPerSecond: number;
  apiCalls: number;
  apiErrors: number;
  lastError: string | null;
  lastErrorAt: string | null;
}

export interface ScannerStatus {
  phase: ScannerPhase;
  stats: ScannerStats;
  config: ScannerConfig;
  recentHits: WalletHit[];
}

export interface ScannerConfig {
  enabled: boolean;
  wordCount: 12 | 15 | 18 | 21 | 24;
  batchSize: number;
  concurrency: number;
  delayBetweenBatchesMs: number;
  delayBetweenRequestsMs: number;
  depth: number;
  workchain: number;
  minBalanceForHit: string;
  minTransactionsForHit: number;
  stopOnFirstHit: boolean;
  maxAttempts: number;
  tonApiKey: string | null;
  tonApiEndpoint: string;
  hitsFilePath: string;
}

export interface ScannerCheckpoint {
  totalAttempts: number;
  totalHits: number;
  lastMnemonicHash: string | null;
  savedAt: string;
}

export interface CheckWalletResult {
  address: string;
  exists: boolean;
  balance: string;
  transactionCount: number;
  lastActivity: string | null;
  error: string | null;
}
