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
export type News = ({ is: "report" } & Report) | { is: "waiting" } | { is: "ended"; ms: number } | { is: "failed"; why: string };
const tell = (news: News) => postMessage(news);

onmessage = async ({ data: { module, disk, image, setup, input, shared } }: MessageEvent<Order>) => {
  const known = supply(input);
  const length = shared && new Int32Array(shared, 0, 1);
  const typed = shared && new Uint8Array(shared, 4);
  let taken = 0;
  try {
    const ms = await machine(
      module,
      disk,
      image,
      setup,
      (into) => {
        const n = known(into);
        if (n || !length || !typed) return n;
        if (!Atomics.load(length, 0)) {
          tell({ is: "waiting" });
          Atomics.wait(length, 0, 0);
        }
        const from = typed.subarray(taken, Math.min(Atomics.load(length, 0), taken + into.length));
        into.set(from);
        taken += from.length;
        if (taken === Atomics.load(length, 0)) {
          taken = 0;
          Atomics.store(length, 0, 0);
        }
        return from.length;
      },
      (r) => tell({ is: "report", ...r }),
    );
    tell({ is: "ended", ms });
  } catch (error) {
    tell({ is: "failed", why: String(error) });
  }
};
