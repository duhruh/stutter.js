import { Allocation } from './allocation.js';

export interface AllocationManagerOptions {
  maxAllocations?: number;
  maxAllocationsPerUser?: number;
}

/**
 * Tracks active TURN allocations by 5-tuple key and enforces global & per-user quotas.
 */
export class AllocationManager {
  private readonly allocations = new Map<string, Allocation>();
  private readonly maxAllocations: number;
  private readonly maxAllocationsPerUser: number;

  constructor(options: AllocationManagerOptions = {}) {
    this.maxAllocations = options.maxAllocations ?? 1000;
    this.maxAllocationsPerUser = options.maxAllocationsPerUser ?? 100;
  }

  get size(): number {
    return this.allocations.size;
  }

  get(fiveTupleKey: string): Allocation | undefined {
    return this.allocations.get(fiveTupleKey);
  }

  has(fiveTupleKey: string): boolean {
    return this.allocations.has(fiveTupleKey);
  }

  canAllocate(username?: string): boolean {
    if (this.allocations.size >= this.maxAllocations) {
      return false;
    }
    if (username !== undefined) {
      let userCount = 0;
      for (const alloc of this.allocations.values()) {
        if (alloc.username === username) {
          userCount++;
          if (userCount >= this.maxAllocationsPerUser) {
            return false;
          }
        }
      }
    }
    return true;
  }

  add(allocation: Allocation): void {
    const existing = this.allocations.get(allocation.fiveTupleKey);
    if (existing) {
      existing.close();
    }
    this.allocations.set(allocation.fiveTupleKey, allocation);
  }

  delete(fiveTupleKey: string): boolean {
    const alloc = this.allocations.get(fiveTupleKey);
    if (!alloc) {
      return false;
    }
    this.allocations.delete(fiveTupleKey);
    alloc.close();
    return true;
  }

  closeAll(): void {
    for (const alloc of this.allocations.values()) {
      alloc.close();
    }
    this.allocations.clear();
  }
}
