import type { EventEmitter } from 'events';

/**
 * Input lines for the REPL, so nothing typed or pasted is lost.
 *
 * readline's question() only listens while it is waiting: lines pasted while a command runs (an
 * /audit, a rate-limit wait) were silently dropped. Here every 'line' event is queued and the REPL
 * takes them in order.
 *
 * Approvals are different: a queued line must never answer an approval prompt — a pasted "yes" that
 * was typed before the question appeared is not consent. nextFresh() takes only a line that arrives
 * AFTER it was called, and leaves queued commands where they are.
 */
export class LineQueue {
  private readonly queued: string[] = [];
  private waiter: ((line: string | null) => void) | null = null;
  private freshWaiter: ((line: string | null) => void) | null = null;
  private closed = false;

  constructor(source: EventEmitter) {
    source.on('line', (line: string) => this.push(line));
    source.on('close', () => this.close());
  }

  push(line: string): void {
    if (this.closed) return;
    if (this.freshWaiter) {
      const w = this.freshWaiter;
      this.freshWaiter = null;
      w(line);
    } else if (this.waiter) {
      const w = this.waiter;
      this.waiter = null;
      w(line);
    } else {
      this.queued.push(line);
    }
  }

  /** Next command line: a queued one first, otherwise the next one typed. null = input closed. */
  next(): Promise<string | null> {
    if (this.queued.length) return Promise.resolve(this.queued.shift()!);
    if (this.closed) return Promise.resolve(null);
    if (this.waiter) return Promise.reject(new Error('LineQueue: next() is already waiting'));
    return new Promise((resolve) => (this.waiter = resolve));
  }

  /** A line typed after this call (for approvals). Queued lines are skipped and kept. null = closed. */
  nextFresh(): Promise<string | null> {
    if (this.closed) return Promise.resolve(null);
    if (this.freshWaiter) return Promise.reject(new Error('LineQueue: nextFresh() is already waiting'));
    return new Promise((resolve) => (this.freshWaiter = resolve));
  }

  /** Lines waiting to run. */
  get pending(): number {
    return this.queued.length;
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    const w = this.waiter;
    const f = this.freshWaiter;
    this.waiter = null;
    this.freshWaiter = null;
    w?.(null);
    f?.(null); // closed input during an approval = no answer = deny
  }
}
