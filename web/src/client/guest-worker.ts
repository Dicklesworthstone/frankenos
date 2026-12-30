/** Runs one virtual machine off the page's own thread, so that the page never waits for it. */
import { machine, type Disk, type Report, type Setup } from "./guest";
import { supply } from "./wasi";

export interface Order {
  module: WebAssembly.Module;
  disk: Disk;
  image: Uint8Array;
  setup: Setup;
  /** Input that is already known. */
  input: Uint8Array;
  /**
   * For typing while the machine runs: a length, then that many bytes. The worker sleeps until the
   * length is set. Without it the input ends with `input`.
   */
  shared?: SharedArrayBuffer;
}
export type News =
  | ({ is: "report" } & Report)
  | { is: "waiting" }
  | { is: "ended"; ms: number; eof?: boolean }
  | { is: "failed"; why: string };
const tell = (news: News) => postMessage(news);

export type WaitFn = (typedArray: Int32Array, index: number, value: number) => "ok" | "not-equal" | "timed-out";

/**
 * Feeds `input` then (if `shared` is provided) interactive chunks via `Atomics.wait`.
 * Posts `onWaiting` at most ONCE per empty-buffer wait so spurious `Atomics.wait` wakeups
 * cannot trigger duplicate `{ is: "waiting" }` notifications or SharedArrayBuffer overwrites,
 * and records `hitEof()` so non-shared replay distinguishes stdin EOF from explicit guest exit.
 */
export function createInputReader(
  input: Uint8Array,
  shared: SharedArrayBuffer | undefined,
  onWaiting: () => void,
  waitFn: WaitFn = Atomics.wait,
) {
  if (shared && shared.byteLength < 8) {
    throw new RangeError("Shared input buffer is too small");
  }
  const known = supply(input);
  const length = shared && new Int32Array(shared, 0, 1);
  const typed = shared && new Uint8Array(shared, 4);
  let taken = 0;
  let eof = false;
  return {
    hitEof: () => eof,
    read(into: Uint8Array): number {
      if (!into.length) return 0;
      const n = known(into);
      if (n) return n;
      if (!length || !typed) {
        eof = true;
        return 0;
      }
      let available = Atomics.load(length, 0);
      if (available === 0) {
        onWaiting();
        while (available === 0) {
          waitFn(length, 0, 0);
          available = Atomics.load(length, 0);
        }
      }
      if (available < 0) {
        eof = true;
        return 0;
      }
      if (available > typed.byteLength) {
        throw new RangeError(`Shared input length ${available} exceeds ${typed.byteLength}`);
      }
      const from = typed.subarray(taken, Math.min(available, taken + into.length));
      into.set(from);
      taken += from.length;
      if (taken >= available) {
        taken = 0;
        Atomics.store(length, 0, 0);
      }
      return from.length;
    },
  };
}

const inWorker =
  "WorkerGlobalScope" in globalThis ||
  (typeof window === "undefined" && typeof process === "undefined" && typeof postMessage === "function");

if (inWorker) {
  onmessage = async ({ data: { module, disk, image, setup, input, shared } }: MessageEvent<Order>) => {
    try {
      const reader = createInputReader(input, shared, () => tell({ is: "waiting" }));
      const ms = await machine(module, disk, image, setup, reader.read, (r) => tell({ is: "report", ...r }));
      tell({ is: "ended", ms, eof: reader.hitEof() });
    } catch (error) {
      tell({ is: "failed", why: String(error) });
    }
  };
}
