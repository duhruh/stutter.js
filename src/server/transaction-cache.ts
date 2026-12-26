import { DEFAULT_TRANSACTION_CACHE_TTL_MS } from '../protocol/constants.js';

interface CacheEntry {
  response: Buffer;
  expiresAt: number;
}

export interface TransactionCacheOptions {
  /** Cache entry TTL in milliseconds (default: 40000ms per RFC 8489 §6.2.1). */
  ttlMs?: number;
  /** Maximum number of cached responses (default: 10000). */
  maxEntries?: number;
  /** Clock function returning milliseconds since epoch. */
  now?: () => number;
}

/**
 * Caches UDP STUN/TURN responses keyed by client 5-tuple and transaction ID
 * so retransmitted requests return the identical response without re-executing.
 */
export class TransactionCache {
  private readonly entries = new Map<string, CacheEntry>();
  private readonly ttlMs: number;
  private readonly maxEntries: number;
  private readonly now: () => number;
  private readonly sweepTimer: NodeJS.Timeout;

  constructor(options: TransactionCacheOptions = {}) {
    this.ttlMs = options.ttlMs ?? DEFAULT_TRANSACTION_CACHE_TTL_MS;
    this.maxEntries = options.maxEntries ?? 10_000;
    this.now = options.now ?? (() => Date.now());

    this.sweepTimer = setInterval(() => this.sweep(), Math.max(5_000, Math.floor(this.ttlMs / 2)));
    this.sweepTimer.unref();
  }

  private static makeKey(fiveTupleKey: string, transactionId: Buffer): string {
    return `${fiveTupleKey}:${transactionId.toString('hex')}`;
  }

  get(fiveTupleKey: string, transactionId: Buffer): Buffer | undefined {
    const key = TransactionCache.makeKey(fiveTupleKey, transactionId);
    const entry = this.entries.get(key);
    if (!entry) {
      return undefined;
    }
    if (this.now() >= entry.expiresAt) {
      this.entries.delete(key);
      return undefined;
    }
    return entry.response;
  }

  set(fiveTupleKey: string, transactionId: Buffer, response: Buffer): void {
    const now = this.now();
    if (this.entries.size >= this.maxEntries) {
      this.sweep(now);
      if (this.entries.size >= this.maxEntries) {
        const oldestKey = this.entries.keys().next().value;
        if (oldestKey !== undefined) {
          this.entries.delete(oldestKey);
        }
      }
    }
    const key = TransactionCache.makeKey(fiveTupleKey, transactionId);
    this.entries.set(key, {
      response,
      expiresAt: now + this.ttlMs,
    });
  }

  get size(): number {
    return this.entries.size;
  }

  sweep(now = this.now()): void {
    for (const [key, entry] of this.entries) {
      if (now >= entry.expiresAt) {
        this.entries.delete(key);
      }
    }
  }

  clear(): void {
    this.entries.clear();
  }

  close(): void {
    clearInterval(this.sweepTimer);
    this.entries.clear();
  }
}
