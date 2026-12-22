/**
 * Just enough WASI preview1 to run the site's two programs as commands: standard input, output and
 * error, random bytes, the time and exit. There are no files and no network, and any other call is refused.
 */
const OK = 0;
const BADF = 8;
const NOSYS = 52;

class Exit {
  constructor(readonly code: number) {}
}
type Call = (...a: number[]) => number;
export interface Io {
  /** Fills some of `into` and says how much. Zero means the input has ended. */
  read(into: Uint8Array): number;
  /** `bytes` is only good during the call. */
  write(to: "out" | "err", bytes: Uint8Array): void;
}

/** Runs a WASI command from start to exit. Gives its exit code and how long it took. */
export async function start(module: WebAssembly.Module, io: Io): Promise<{ code: number; ms: number }> {
  let memory: WebAssembly.Memory;
  const view = () => new DataView(memory.buffer);
  const bytes = (ptr: number, len: number) => new Uint8Array(memory.buffer, ptr, len);
  /** The buffers a vectored read or write names. */
  const buffers = (list: number, count: number) =>
    Array.from({ length: count }, (_, i) => bytes(view().getUint32(list + i * 8, true), view().getUint32(list + i * 8 + 4, true)));
  const none = (count = 0, size = 0) => {
    view().setUint32(count, 0, true);
    view().setUint32(size, 0, true);
    return OK;
  };
  const wasi: Record<string, Call> = {
    args_sizes_get: none,
    args_get: () => OK,
    environ_sizes_get: none,
    environ_get: () => OK,
    fd_write(fd = 0, list = 0, count = 0, total = 0) {
      if (fd !== 1 && fd !== 2) return BADF;
      let n = 0;
      for (const b of buffers(list, count)) {
        if (b.length) io.write(fd === 1 ? "out" : "err", b);
        n += b.length;
      }
      view().setUint32(total, n, true);
      return OK;
    },
    fd_read(fd = 0, list = 0, count = 0, total = 0) {
      if (fd !== 0) return BADF;
      let n = 0;
      for (const b of buffers(list, count)) {
        if (!b.length) continue;
        const got = io.read(b);
        n += got;
        if (got < b.length) break;
      }
      view().setUint32(total, n, true);
      return OK;
    },
    random_get(ptr = 0, len = 0) {
      crypto.getRandomValues(bytes(ptr, len));
      return OK;
    },
    clock_time_get: ((_clock: number, _precision: bigint, at: number) => {
      view().setBigUint64(at, BigInt(Math.round((performance.timeOrigin + performance.now()) * 1000)) * 1000n, true);
      return OK;
    }) as unknown as Call,
    proc_exit(code = 0) {
      throw new Exit(code);
    },
  };
  const instance = await WebAssembly.instantiate(module, {
    wasi_snapshot_preview1: new Proxy(wasi, { get: (target, name: string) => target[name] ?? (() => NOSYS) }),
  });
  memory = instance.exports.memory as WebAssembly.Memory;
  const from = performance.now();
  let code = 0;
  try {
    (instance.exports._start as () => void)();
  } catch (e) {
    if (!(e instanceof Exit)) throw e;
    code = e.code;
  }
  return { code, ms: performance.now() - from };
}

/** Input that is all there from the beginning. */
export function supply(...parts: Uint8Array[]) {
  let [i, at] = [0, 0];
  return (into: Uint8Array) => {
    while (i < parts.length && at === parts[i]!.length) [i, at] = [i + 1, 0];
    const part = parts[i]?.subarray(at, at + into.length);
    if (!part) return 0;
    into.set(part);
    at += part.length;
    return part.length;
  };
}
