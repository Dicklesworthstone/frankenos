/** Boots virtual machines for the figures, and keeps what the last one wrote to its audit log. */
import { get } from "./engine";
import type { Disk, Report, Setup, Trace } from "./guest";
import type { News, Order } from "./guest-worker";

export type Program = "console" | "sqlite" | "lua" | "lab";
interface Manifest {
  wasm: string;
  worker: string;
  quakes: string;
  disks: Record<Program, Disk & { url: string }>;
  /** Arm64 system call numbers. */
  calls: Record<number, string>;
}
let manifest: Manifest | undefined;
export const about = () => (manifest ??= JSON.parse(document.querySelector("#machine-manifest")!.textContent!) as Manifest);

/** Keeps the first success. A failed fetch can be tried again. */
function once<K, T>(load: (key: K) => Promise<T>) {
  const kept = new Map<K, Promise<T>>();
  return (key: K) => {
    const have = kept.get(key);
    if (have) return have;
    const made = load(key);
    kept.set(key, made);
    made.catch(() => kept.delete(key));
    return made;
  };
}
const kernel = once(async (url: string) => WebAssembly.compile(await (await get(url)).arrayBuffer()));
const image = once(async (name: Program) => {
  const packed = (await get(about().disks[name].url)).body!;
  return new Uint8Array(await new Response(packed.pipeThrough(new DecompressionStream("gzip"))).arrayBuffer());
});
const quakes = once(async (url: string) => new Uint8Array(await (await get(url)).arrayBuffer()));
export const earthquakes = () => quakes(about().quakes);
/** A worker doesn't say why its script is missing. So the script is fetched here first, and the browser keeps it. */
const script = once(async (url: string) => void (await (await get(url)).arrayBuffer()));
/** Fetches what a boot needs, so that the first one starts at once. */
export const prepare = (name: Program) => Promise.all([kernel(about().wasm), image(name), script(about().worker)]);

export interface Listener {
  report(r: Report): void;
  /** The program waits for a line. */
  waiting?(): void;
  /** Milliseconds from start to end. */
  ended?(ms: number): void;
  failed?(why: string): void;
}
export interface Running {
  type(line: string): void;
  stop(): void;
}

/** Typing into a running machine takes shared memory, which browsers allow only on an isolated page. */
const canShare = () => typeof SharedArrayBuffer === "function" && globalThis.crossOriginIsolated === true;

/** Every system call that a program on this page has made, by its Arm64 number. */
const used = new Set<number>();
const watchers = new Set<(used: ReadonlySet<number>) => void>();
function note(trace: Trace[]) {
  const before = used.size;
  for (const t of trace) if (t.on === "call") used.add(t.nr);
  if (used.size > before) for (const w of watchers) w(used);
}
export function watchCalls(read: (used: ReadonlySet<number>) => void) {
  watchers.add(read);
  read(used);
}

export interface ReplayCursor {
  text: number;
  trace: number;
}

/**
 * Slices a replayed report past already-shown text and visible (non-`"off"`) trace events.
 * Counting only visible trace events prevents the prior turn's shutdown `{ on: "off" }` event
 * from dropping the first new trace event on the next non-shared replay turn.
 */
export function sliceReport(
  report: Report,
  seen: ReplayCursor,
  shown: ReplayCursor,
): { report: Report; seen: ReplayCursor } {
  const visible = report.trace.filter((t) => t.on !== "off");
  const text = report.text.slice(Math.max(0, shown.text - seen.text));
  const trace = visible.slice(Math.max(0, shown.trace - seen.trace));
  return {
    report: { text, trace },
    seen: { text: seen.text + report.text.length, trace: seen.trace + visible.length },
  };
}

/** Routes a worker `"ended"` message: non-shared interactive turns wait only on stdin EOF. */
export function routeEnded(
  news: { ms: number; eof?: boolean },
  nonSharedInteractive: boolean,
  seen: ReplayCursor,
  on: Listener,
): { ended: boolean; shown?: ReplayCursor } {
  if (nonSharedInteractive && news.eof) {
    on.waiting?.();
    return { ended: false, shown: seen };
  }
  on.ended?.(news.ms);
  return { ended: true };
}

/** Boots a program and leaves it running for `type`. With `once`, its input ends after `typed` instead. */
export async function boot(name: Program, setup: Setup, on: Listener, once = false, typed = ""): Promise<Running> {
  const [module, disk] = await prepare(name);
  let worker: Worker | undefined;
  let stopped = false;
  const SHARED_CAP = 4096;
  const shared = !once && canShare() ? new SharedArrayBuffer(4 + SHARED_CAP) : undefined;
  const sharedLen = shared && new Int32Array(shared, 0, 1);
  const encoder = new TextEncoder();
  const queue: Uint8Array[] = [];
  let ready = false;
  // Without shared memory, each new line starts the machine over with everything typed so far, and
  // what has been shown already is left out.
  let history = typed;
  let shown: ReplayCursor = { text: 0, trace: 0 };

  const send = () => {
    if (!shared || !sharedLen) return;
    if (Atomics.load(sharedLen, 0) !== 0) return;
    while (queue.length && queue[0]!.length === 0) queue.shift();
    const bytes = queue.shift();
    if (!bytes) return;
    ready = false;
    new Uint8Array(shared, 4).set(bytes);
    Atomics.store(sharedLen, 0, bytes.length);
    Atomics.notify(sharedLen, 0);
  };
  const go = () => {
    worker?.terminate();
    const w = (worker = new Worker(about().worker, { type: "module" }));
    let seen: ReplayCursor = { text: 0, trace: 0 };
    const total = { ...shown };
    w.onmessage = ({ data }: MessageEvent<News>) => {
      if (stopped) return;
      // A worker outlives its program, with the whole machine in its memory, until it is told to go.
      if (data.is === "ended" || data.is === "failed") w.terminate();
      if (data.is === "report") {
        const next = sliceReport(data, seen, total);
        seen = next.seen;
        note(next.report.trace);
        if (next.report.text || next.report.trace.length) on.report(next.report);
      } else if (data.is === "waiting") {
        if (sharedLen && Atomics.load(sharedLen, 0) !== 0) return;
        ready = true;
        if (queue.length) send();
        else on.waiting?.();
      } else if (data.is === "failed") on.failed?.(data.why);
      else {
        const routed = routeEnded(data, !shared && !once, seen, on);
        if (routed.shown) shown = routed.shown;
        if (routed.ended) stopped = true;
      }
    };
    w.onerror = (e) => {
      w.terminate();
      // There is no message if the script itself didn't load.
      if (!stopped) on.failed?.(e.message || "The machine didn’t load. Boot it again to retry.");
    };
    const { url: _, ...facts } = about().disks[name];
    w.postMessage({ module, disk: facts, image: disk, setup, input: new TextEncoder().encode(history), shared } satisfies Order);
  };
  go();
  return {
    type(line) {
      if (stopped) return;
      if (shared) {
        const bytes = encoder.encode(line);
        if (!bytes.length) return;
        for (let off = 0; off < bytes.length; off += SHARED_CAP) {
          queue.push(bytes.subarray(off, Math.min(bytes.length, off + SHARED_CAP)));
        }
        if (ready) send();
      } else {
        history += line;
        go();
      }
    },
    stop() {
      stopped = true;
      worker?.terminate();
    },
  };
}

export interface Result extends Report {
  ms: number;
  /** It showed no sign of ending, and was switched off. */
  cut: boolean;
}
/** How long a program may run, and how much it may do, before `run` switches the machine off. */
const LIMIT = { ms: 10_000, events: 200_000 };
/**
 * Boots a program, types to it, lets it run to its end, and gives everything it did. An abort switches
 * the machine off, and the result never comes.
 */
export async function run(name: Program, setup: Setup, typed = "", signal?: AbortSignal): Promise<Result> {
  const all: Report = { text: "", trace: [] };
  await prepare(name);
  signal?.throwIfAborted();
  const from = performance.now();
  let machine: Running | undefined;
  let clock = 0;
  let over = false;
  let onAbort: (() => void) | undefined;
  try {
    return await new Promise<Result>((resolve, reject) => {
      const cut = () => resolve({ ...all, ms: performance.now() - from, cut: true });
      onAbort = () => reject(signal?.reason);
      signal?.addEventListener("abort", onAbort, { once: true });
      clock = window.setTimeout(cut, LIMIT.ms);
      boot(
        name,
        setup,
        {
          report(r) {
            all.text += r.text;
            for (const t of r.trace) all.trace.push(t);
            if (all.trace.length > LIMIT.events) cut();
          },
          ended: (ms) => resolve({ ...all, ms, cut: false }),
          failed: (why) => reject(Error(why)),
        },
        true,
        typed,
      ).then((m) => {
        machine = m;
        // It may have been called off while it was starting.
        if (over) m.stop();
      }, reject);
    });
  } finally {
    over = true;
    clearTimeout(clock);
    if (onAbort) signal?.removeEventListener("abort", onAbort);
    machine?.stop();
  }
}
/** The result of a program that is known to end. If the device was too slow to get that far, there is none. */
export function whole(r: Result) {
  if (r.cut) throw Error("The program was switched off before its end.");
  return r;
}

/* ---------- The audit log ---------- */
/** One 64-byte record, as it lies on the disk (`witness_hash_record` in the kernel). */
export interface Entry {
  seq: number;
  kind: number;
  decision: number;
  outcome: number;
  target: string;
  hash: string;
}
export function entry(record: string): Entry {
  if (!/^[0-9a-fA-F]{128}$/.test(record)) {
    throw new Error(`Invalid 64-byte witness record hex (length ${record.length})`);
  }
  const byte = (i: number) => parseInt(record.slice(i * 2, i * 2 + 2), 16);
  const target = Array.from({ length: 16 }, (_, i) => byte(16 + i));
  const end = target.indexOf(0);
  return {
    seq: (byte(8) | (byte(9) << 8) | (byte(10) << 16) | (byte(11) << 24)) >>> 0,
    kind: byte(12) | (byte(13) << 8),
    decision: byte(14),
    outcome: byte(15),
    target: String.fromCharCode(...target.slice(0, end < 0 ? 16 : end)),
    hash: record.slice(64, 80),
  };
}
export const entries = (trace: Trace[]) => trace.flatMap((t) => (t.on === "audit" ? [entry(t.record)] : []));

/** The newest whole log, from whichever figure ran a machine last. */
let log: { from: string; entries: Entry[] } | undefined;
const readers = new Set<(from: string, log: Entry[]) => void>();
export function publish(from: string, list: Entry[]) {
  if (!list.length) return;
  log = { from, entries: list };
  for (const r of readers) r(from, list);
}
export function follow(read: (from: string, log: Entry[]) => void) {
  readers.add(read);
  if (log) read(log.from, log.entries);
}
