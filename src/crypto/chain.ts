/**
 * TON Blockchain Interaction Module
 *
 * Connects to TON blockchain via public API endpoints to check
 * wallet state, balance, and transaction history. Used by the
 * autonomous scanner and API endpoints to determine if a generated
 * address has real on-chain activity.
 */

import { TonClient, Address, fromNano } from "@ton/ton";

export interface WalletState {
  address: string;
  exists: boolean;
  balance: string;
  balanceNano: bigint;
  status: "uninitialized" | "active" | "frozen";
  lastTxLt: string | null;
  lastTxHash: string | null;
  dataHash: string | null;
  timestamp: number | null;
}

export interface ChainConfig {
  /** TON API endpoint URL. Defaults to public mainnet endpoint. */
  endpoint?: string;
  /** TON Center API key for higher rate limits (optional) */
  apiKey?: string;
  /** Request timeout in milliseconds */
  timeoutMs?: number;
  /** Maximum retries for failed requests */
  maxRetries?: number;
  /** Delay between retries in milliseconds */
  retryDelayMs?: number;
}

const DEFAULT_TIMEOUT_MS = 15_000;
const DEFAULT_MAX_RETRIES = 3;
const DEFAULT_RETRY_DELAY_MS = 1_000;

const FALLBACK_ENDPOINTS = [
  "https://toncenter.com/api/v2JSONRPC",
  "https://rpc.tonxapi.com/v2JSONRPC",
  "https://mainnet.tonhubapi.com",
];

export class TonChainClient {
  private client: TonClient;
  private config: Required<
    Pick<ChainConfig, "timeoutMs" | "maxRetries" | "retryDelayMs">
  > & {
    endpoint: string;
    apiKey: string;
  };
  private requestCount = 0;
  private errorCount = 0;
  private lastError: string | null = null;
  private initialized = false;

  constructor(config: ChainConfig = {}) {
    this.config = {
      endpoint: config.endpoint || FALLBACK_ENDPOINTS[0],
      apiKey: config.apiKey || "",
      timeoutMs: config.timeoutMs ?? DEFAULT_TIMEOUT_MS,
      maxRetries: config.maxRetries ?? DEFAULT_MAX_RETRIES,
      retryDelayMs: config.retryDelayMs ?? DEFAULT_RETRY_DELAY_MS,
    };

    this.client = this.createClient(this.config.endpoint);
  }

  private createClient(endpoint: string): TonClient {
    return new TonClient({
      endpoint,
      apiKey: this.config.apiKey || undefined,
      timeout: this.config.timeoutMs,
    });
  }

  /**
   * Initialize the client. If no endpoint was configured,
   * probes fallback endpoints to find a working one.
   */
  async initialize(): Promise<void> {
    if (this.initialized) return;

    // If the configured endpoint is a fallback placeholder, probe them all
    if (!this.config.endpoint) {
      console.log("[chain] No endpoint configured, probing fallbacks...");
      let found = false;

      for (const candidate of FALLBACK_ENDPOINTS) {
        try {
          console.log(`[chain] Trying ${candidate}...`);
          const probeClient = this.createClient(candidate);
          // Simple connectivity check — try getting the masterchain info
          await probeClient.getBalance(
            Address.parse("EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c"),
          );
          this.client = probeClient;
          this.config.endpoint = candidate;
          found = true;
          console.log(`[chain] Using endpoint: ${candidate}`);
          break;
        } catch {
          console.warn(`[chain] ${candidate} failed, trying next...`);
        }
      }

      if (!found) {
        this.config.endpoint = FALLBACK_ENDPOINTS[0];
        this.client = this.createClient(this.config.endpoint);
        console.log(
          `[chain] All probes failed, falling back to ${this.config.endpoint}`,
        );
      }
    }

    this.initialized = true;
    console.log(
      `[chain] Client initialized with endpoint: ${this.config.endpoint}`,
    );
  }

  /**
   * Check wallet state on the TON blockchain.
   * Returns full wallet information including balance and status.
   */
  async getWalletState(address: string): Promise<WalletState | null> {
    await this.initialize();

    for (let attempt = 1; attempt <= this.config.maxRetries; attempt++) {
      try {
        this.requestCount++;
        const addr = Address.parse(address);
        const state = await this.client.getContractState(addr);

        const balanceNano = state.balance;
        const balance = fromNano(balanceNano);
        // state.state is a string union: "uninitialized" | "active" | "frozen"
        const status = state.state;

        const lastTxLt = state.lastTransaction?.lt ?? null;
        const lastTxHash = state.lastTransaction?.hash ?? null;
        const dataHash =
          state.data !== null ? state.data.toString("hex") : null;
        const timestamp = state.timestampt ?? null;

        return {
          address,
          exists: status !== "uninitialized",
          balance,
          balanceNano,
          status,
          lastTxLt,
          lastTxHash,
          dataHash,
          timestamp,
        };
      } catch (error: any) {
        this.errorCount++;
        this.lastError = error.message || String(error);

        // Don't retry on 404 or invalid address errors
        if (
          error.message?.includes("not found") ||
          error.message?.includes("invalid") ||
          error.message?.includes("Cannot read")
        ) {
          return null;
        }

        if (attempt < this.config.maxRetries) {
          const delay = this.config.retryDelayMs * attempt;
          console.warn(
            `[chain] Retry ${attempt}/${this.config.maxRetries} for ${address}: ${error.message}`,
          );
          await new Promise((resolve) => setTimeout(resolve, delay));
        } else {
          console.error(
            `[chain] Failed to get wallet state for ${address} after ${this.config.maxRetries} attempts: ${error.message}`,
          );
          return null;
        }
      }
    }

    return null;
  }

  /**
   * Quick check: does this address have any activity on-chain?
   * Returns true if the wallet exists (active/frozen) OR has a non-zero balance.
   */
  async hasActivity(address: string): Promise<boolean> {
    const state = await this.getWalletState(address);
    if (!state) return false;
    return state.exists || state.balanceNano > 0n;
  }

  /**
   * Quick check: does this address have a non-zero balance?
   */
  async hasBalance(address: string): Promise<boolean> {
    const state = await this.getWalletState(address);
    if (!state) return false;
    return state.balanceNano > 0n;
  }

  /**
   * Get recent transactions for an address.
   * Returns the transactions array or null on error.
   */
  async getTransactions(
    address: string,
    limit: number = 1,
  ): Promise<any[] | null> {
    await this.initialize();

    try {
      this.requestCount++;
      const addr = Address.parse(address);
      const transactions = await this.client.getTransactions(addr, {
        limit,
        lt: undefined,
        hash: undefined,
      });
      return transactions;
    } catch {
      return null;
    }
  }

  /**
   * Get the number of recent transactions for an address.
   * Returns null if the info is not accessible.
   */
  async getTransactionCount(address: string): Promise<number | null> {
    const txs = await this.getTransactions(address, 1);
    return txs ? txs.length : null;
  }

  /**
   * Check multiple addresses in sequence with rate limiting.
   * Yields results as they come in.
   */
  async *checkAddresses(
    addresses: string[],
    delayBetweenMs: number = 200,
  ): AsyncGenerator<
    { address: string; state: WalletState | null; error?: string },
    void,
    unknown
  > {
    for (const address of addresses) {
      try {
        const state = await this.getWalletState(address);
        yield { address, state };
      } catch (error: any) {
        yield { address, state: null, error: error.message };
      }

      // Rate limiting delay between requests
      if (delayBetweenMs > 0) {
        await new Promise((resolve) => setTimeout(resolve, delayBetweenMs));
      }
    }
  }

  /** Get client stats for monitoring */
  getStats(): {
    endpoint: string;
    requestCount: number;
    errorCount: number;
    lastError: string | null;
  } {
    return {
      endpoint: this.config.endpoint,
      requestCount: this.requestCount,
      errorCount: this.errorCount,
      lastError: this.lastError,
    };
  }

  /** Reset stats counters */
  resetStats(): void {
    this.requestCount = 0;
    this.errorCount = 0;
    this.lastError = null;
  }
}

/** Singleton instance for shared use across the application */
let _instance: TonChainClient | null = null;

export function getChainClient(config?: ChainConfig): TonChainClient {
  if (!_instance) {
    _instance = new TonChainClient(config);
  }
  return _instance;
}

export function resetChainClient(): void {
  _instance = null;
}
