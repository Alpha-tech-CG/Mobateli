/**
 * Guard rails shared by the cloud collectors: every provider call goes
 * through a budget that spaces calls (rate limit), counts them (hard cap),
 * caps the resources kept and the pages read, and records failures instead
 * of throwing. A listing that could not be read completely marks the
 * inventory `partial`: findings are then added but never closed, and no asset
 * is deactivated — an incomplete view must not look like a clean one.
 */

export interface CollectLimits {
  /** Provider API calls per sync, all kinds included. */
  maxCalls: number;
  /** Minimum spacing between two calls (ms): ~20 calls/s at 50. */
  minIntervalMs: number;
  /** Resources kept per sync. */
  maxResources: number;
  /** Pages read per listing. */
  maxPages: number;
}

export const DEFAULT_COLLECT_LIMITS: CollectLimits = { maxCalls: 1500, minIntervalMs: 50, maxResources: 2000, maxPages: 20 };

const sleepReal = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/** Provider error code without the message (which may quote an ARN, never a secret, but stays short). */
export function errorCode(err: unknown): string {
  if (err && typeof err === "object") {
    const e = err as { name?: unknown; code?: unknown; Code?: unknown; statusCode?: unknown; status?: unknown };
    for (const v of [e.Code, e.code, e.name]) if (typeof v === "string" && v && v !== "Error") return v.slice(0, 80);
    for (const v of [e.statusCode, e.status]) if (typeof v === "number") return `HTTP ${v}`;
  }
  return "erreur";
}

export class CallBudget {
  calls = 0;
  partial = false;
  readonly warnings: string[] = [];
  private last = Number.NEGATIVE_INFINITY;
  private resources = 0;

  constructor(
    readonly limits: CollectLimits = DEFAULT_COLLECT_LIMITS,
    private readonly sleep: (ms: number) => Promise<void> = sleepReal,
    private readonly clock: () => number = Date.now,
  ) {}

  get exhausted(): boolean {
    return this.calls >= this.limits.maxCalls;
  }

  warn(text: string) {
    if (this.warnings.length < 50 && !this.warnings.includes(text)) this.warnings.push(text.slice(0, 200));
  }

  /** Wait for the rate limit and count one call; false when the budget is spent. */
  async tick(label: string): Promise<boolean> {
    if (this.exhausted) {
      this.partial = true;
      this.warn(`Budget d'appels atteint (${this.limits.maxCalls}) : ${label} et la suite non lus.`);
      return false;
    }
    const wait = this.last + this.limits.minIntervalMs - this.clock();
    if (wait > 0) await this.sleep(wait);
    this.last = this.clock();
    this.calls++;
    return true;
  }

  /**
   * One call. `listing`: a failure means resources may be missing (partial);
   * otherwise only the attribute stays unknown. `expected` error codes are
   * answers, not failures (e.g. NoSuchPublicAccessBlockConfiguration).
   */
  async call<T>(label: string, fn: () => Promise<T>, opts: { listing?: boolean; expected?: (code: string) => boolean } = {}): Promise<{ ok: true; value: T } | { ok: false; code: string }> {
    if (!(await this.tick(label))) return { ok: false, code: "budget" };
    try {
      return { ok: true, value: await fn() };
    } catch (err) {
      const code = errorCode(err);
      if (opts.expected?.(code)) return { ok: false, code };
      if (opts.listing) this.partial = true;
      this.warn(`${label} : ${code}`);
      return { ok: false, code };
    }
  }

  /** Reserve room for one more resource; false (and partial) past the cap. */
  admit(): boolean {
    if (this.resources >= this.limits.maxResources) {
      if (!this.partial) this.warn(`Plafond de ${this.limits.maxResources} ressources atteint : inventaire tronqué.`);
      this.partial = true;
      return false;
    }
    this.resources++;
    return true;
  }

  /**
   * Walk an SDK auto-paginated iterator (Azure, GCP): one budget tick per
   * `pageSize` items so the rate limit also spaces the hidden page fetches
   * (the iterator only fetches the next page when asked).
   */
  async iterate<T>(label: string, iterable: AsyncIterable<T>, onItem: (item: T) => boolean | void, pageSize = 100): Promise<void> {
    let n = 0;
    if (!(await this.tick(label))) return;
    try {
      for await (const item of iterable) {
        if (onItem(item) === false) return;
        n++;
        if (n % pageSize === 0) {
          if (n / pageSize >= this.limits.maxPages) {
            this.partial = true;
            this.warn(`${label} : plus de ${this.limits.maxPages} pages, liste tronquée.`);
            return;
          }
          if (!(await this.tick(label))) return;
        }
      }
    } catch (err) {
      this.partial = true;
      this.warn(`${label} : ${errorCode(err)}`);
    }
  }
}
