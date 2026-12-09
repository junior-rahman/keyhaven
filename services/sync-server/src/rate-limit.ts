export interface RateLimiterOptions {
  maxAttempts: number;
  windowMs: number;
  now?: () => number;
}

export class RateLimiter {
  private readonly hits = new Map<string, number[]>();
  private readonly maxAttempts: number;
  private readonly windowMs: number;
  private readonly now: () => number;

  constructor(opts: RateLimiterOptions) {
    this.maxAttempts = opts.maxAttempts;
    this.windowMs = opts.windowMs;
    this.now = opts.now ?? (() => Date.now());
  }

  get bucketCount(): number {
    return this.hits.size;
  }

  private pruneExpired(cutoff: number): void {
    for (const [k, timestamps] of this.hits.entries()) {
      const latest = timestamps[timestamps.length - 1];
      if (latest === undefined || latest <= cutoff) {
        this.hits.delete(k);
      }
    }
  }

  checkAndRecord(key: string): boolean {
    const t = this.now();
    const cutoff = t - this.windowMs;
    if (this.hits.size > 0) {
      this.pruneExpired(cutoff);
    }
    const prev = this.hits.get(key) ?? [];
    const recent = prev.filter((ts) => ts > cutoff);
    if (recent.length >= this.maxAttempts) {
      this.hits.set(key, recent);
      return false;
    }
    recent.push(t);
    this.hits.set(key, recent);
    return true;
  }
}
