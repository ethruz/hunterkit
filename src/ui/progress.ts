import { stripControl, Theme } from './theme';

const FRAMES = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];

export const duration = (ms: number): string => {
  const s = Math.max(0, Math.round(ms / 1000));
  return s >= 60 ? `${Math.floor(s / 60)}m ${s % 60}s` : `${s}s`;
};

export interface ProgressStream { write(s: string): unknown; columns?: number }

/**
 * One live line for work in progress: a spinner, what is happening, and how long it has taken.
 * Lines worth keeping are printed above it with note(). When output isn't a terminal nothing is
 * animated: only the notes are printed, so logs and pipes stay clean.
 */
export class Progress {
  private label = '';
  private startedAt = 0;
  private waitUntil = 0;
  private waitWhy = '';
  private frame = 0;
  private timer: NodeJS.Timeout | undefined;
  private paused = false;

  constructor(
    private readonly theme: Theme,
    private readonly out: ProgressStream = process.stdout,
    private readonly live: boolean = Boolean(process.stdout.isTTY) && process.env.TERM !== 'dumb',
    private readonly now: () => number = () => Date.now()
  ) {}

  get running(): boolean { return this.startedAt > 0; }
  get elapsed(): number { return this.startedAt ? this.now() - this.startedAt : 0; }

  start(label: string): void {
    this.label = label;
    this.startedAt = this.now();
    this.waitUntil = 0;
    this.paused = false;
    if (!this.live) return;
    this.out.write('\x1b[?25l'); // hide the cursor while the line redraws
    this.timer = setInterval(() => this.draw(), 100);
    this.timer.unref?.();
    this.draw();
  }

  set(label: string): void {
    this.label = label;
    this.waitUntil = 0;
    this.draw();
  }

  /** Shows a countdown until the wait is over. */
  wait(ms: number, why: string): void {
    this.waitUntil = this.now() + ms;
    this.waitWhy = why;
    this.draw();
  }

  /** Keeps a line: printed above the spinner. `text` is already coloured by the caller. */
  note(text: string): void {
    this.clear();
    this.out.write(`${text}\n`);
    this.draw();
  }

  /** Steps aside while something else writes to the terminal (an approval question). */
  pause(): void { this.clear(); this.paused = true; if (this.live && this.running) this.out.write('\x1b[?25h'); }
  resume(): void { this.paused = false; if (this.live && this.running) this.out.write('\x1b[?25l'); this.draw(); }

  stop(): number {
    const took = this.elapsed;
    if (this.timer) clearInterval(this.timer);
    this.timer = undefined;
    this.clear();
    if (this.live && this.running) this.out.write('\x1b[?25h');
    this.startedAt = 0;
    return took;
  }

  /** The current line without colour (also what tests read). */
  line(): string {
    const left = this.waitUntil - this.now();
    const what = left > 0 ? `${this.label} · ${this.waitWhy}, ${duration(left)} left` : this.label;
    return `${what} · ${duration(this.elapsed)}`;
  }

  private clear(): void { if (this.live && this.running && !this.paused) this.out.write('\r\x1b[2K'); }

  private draw(): void {
    if (!this.live || !this.running || this.paused) return;
    const width = Math.max(20, (this.out.columns ?? 80) - 4);
    let text = stripControl(this.line()).replace(/\s+/g, ' ');
    if (text.length > width) text = `${text.slice(0, width - 1)}…`; // a wrapped line could not be cleared
    this.frame = (this.frame + 1) % FRAMES.length;
    this.out.write(`\r\x1b[2K${this.theme.paint('title', FRAMES[this.frame]!)} ${this.theme.paint(this.waitUntil > this.now() ? 'warn' : 'dim', text)}`);
  }
}
