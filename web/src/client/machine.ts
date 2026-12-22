/** Boots virtual machines for the figures, and keeps what the last one wrote to its audit log. */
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
async function get(url: string) {
  const r = await fetch(url);
  if (!r.ok) throw Error(`${url} answered ${r.status}`);
  return r;
}
const kernel = once(async (url: string) => WebAssembly.compile(await (await get(url)).arrayBuffer()));
const image = once(async (name: Program) => {
  const packed = (await get(about().disks[name].url)).body!;
  return new Uint8Array(await new Response(packed.pipeThrough(new DecompressionStream("gzip"))).arrayBuffer());
});
const quakes = once(async (url: string) => new Uint8Array(await (await get(url)).arrayBuffer()));
export const earthquakes = () => quakes(about().quakes);
/** Fetches what a boot needs, so that the first one starts at once. */
export const prepare = (name: Program) => Promise.all([kernel(about().wasm), image(name)]);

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

/** Boots a program and leaves it running for `type`. With `once`, its input ends after `typed` instead. */
export async function boot(name: Program, setup: Setup, on: Listener, once = false, typed = ""): Promise<Running> {
  const [module, disk] = await prepare(name);
  let worker: Worker | undefined;
  let stopped = false;
  const shared = !once && canShare() ? new SharedArrayBuffer(4 + 4096) : undefined;
  const queue: string[] = [];
  let ready = false;
  // Without shared memory, each new line starts the machine over with everything typed so far, and
  // what has been shown already is left out.
  let history = typed;
  let shown = { text: 0, trace: 0 };

  const send = () => {
    const line = queue.shift();
    if (line === undefined || !shared) return;
    ready = false;
    const bytes = new TextEncoder().encode(line).subarray(0, 4096);
    new Uint8Array(shared, 4).set(bytes);
    const length = new Int32Array(shared, 0, 1);
    Atomics.store(length, 0, bytes.length);
    Atomics.notify(length, 0);
  };
  const go = () => {
    worker?.terminate();
    worker = new Worker(about().worker, { type: "module" });
    let seen = { text: 0, trace: 0 };
    const total = { ...shown };
    worker.onmessage = ({ data }: MessageEvent<News>) => {
      if (stopped) return;
      if (data.is === "report") {
        const text = data.text.slice(Math.max(0, total.text - seen.text));
        const trace = data.trace.slice(Math.max(0, total.trace - seen.trace)).filter((t) => t.on !== "off");
        seen = { text: seen.text + data.text.length, trace: seen.trace + data.trace.length };
        note(trace);
        if (text || trace.length) on.report({ text, trace });
      } else if (data.is === "waiting") {
        ready = true;
        if (queue.length) send();
        else on.waiting?.();
      } else if (data.is === "failed") on.failed?.(data.why);
      else if (!shared && !once) {
        shown = seen;
        on.waiting?.();
      } else on.ended?.(data.ms);
    };
    worker.onerror = (e) => on.failed?.(e.message);
    const { url: _, ...facts } = about().disks[name];
    worker.postMessage({ module, disk: facts, image: disk, setup, input: new TextEncoder().encode(history), shared } satisfies Order);
  };
  go();
  return {
    type(line) {
      if (stopped) return;
      if (shared) {
        queue.push(line);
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
}
/** Boots a program, types to it, lets it run to its end, and gives everything it did. */
export const run = (name: Program, setup: Setup, typed = "") =>
  new Promise<Result>((resolve, reject) => {
    const all: Report = { text: "", trace: [] };
    boot(
      name,
      setup,
      {
        report(r) {
          all.text += r.text;
          all.trace.push(...r.trace);
        },
        ended: (ms) => resolve({ ...all, ms }),
        failed: (why) => reject(Error(why)),
      },
      true,
      typed,
    ).catch(reject);
  });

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
  const byte = (i: number) => parseInt(record.slice(i * 2, i * 2 + 2), 16);
  const target = Array.from({ length: 16 }, (_, i) => byte(16 + i));
  const end = target.indexOf(0);
  return {
    seq: byte(8) | (byte(9) << 8) | (byte(10) << 16),
    kind: byte(12),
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
