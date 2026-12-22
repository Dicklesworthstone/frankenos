/**
 * Just enough WASI preview1 to run the engine as a command: stdin, stdout, stderr, random bytes and
 * exit. It has no files, clock or network, and any other call is refused.
 */
const OK = 0;
const BADF = 8;
const NOSYS = 52;

class Exit {
  constructor(readonly code: number) {}
}
export interface Run {
  code: number;
  stdout: Uint8Array;
  stderr: string;
  ms: number;
}
function join(parts: Uint8Array[]) {
  const all = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    all.set(p, at);
    at += p.length;
  }
  return all;
}

/** Runs a WASI command module once, start to exit. */
export async function run(module: WebAssembly.Module, input: string): Promise<Run> {
  const stdin = new TextEncoder().encode(input);
  const out: Uint8Array[] = [];
  const err: Uint8Array[] = [];
  let read = 0;
  let memory: WebAssembly.Memory;
  const view = () => new DataView(memory.buffer);
  const bytes = () => new Uint8Array(memory.buffer);
  /** The buffers a vectored read or write names. */
  const buffers = (list: number, count: number) =>
    Array.from({ length: count }, (_, i) => [view().getUint32(list + i * 8, true), view().getUint32(list + i * 8 + 4, true)] as const);
  const none = (countPtr: number, sizePtr: number) => {
    view().setUint32(countPtr, 0, true);
    view().setUint32(sizePtr, 0, true);
    return OK;
  };
  const wasi: Record<string, (...a: number[]) => number> = {
    args_sizes_get: none as (...a: number[]) => number,
    args_get: () => OK,
    environ_sizes_get: none as (...a: number[]) => number,
    environ_get: () => OK,
    fd_write(fd = 0, list = 0, count = 0, total = 0) {
      if (fd !== 1 && fd !== 2) return BADF;
      let n = 0;
      for (const [ptr, len] of buffers(list, count)) {
        (fd === 1 ? out : err).push(bytes().slice(ptr, ptr + len));
        n += len;
      }
      view().setUint32(total, n, true);
      return OK;
    },
    fd_read(fd = 0, list = 0, count = 0, total = 0) {
      if (fd !== 0) return BADF;
      const from = read;
      for (const [ptr, len] of buffers(list, count)) {
        const chunk = stdin.subarray(read, read + len);
        bytes().set(chunk, ptr);
        read += chunk.length;
      }
      view().setUint32(total, read - from, true);
      return OK;
    },
    random_get(ptr = 0, len = 0) {
      crypto.getRandomValues(bytes().subarray(ptr, ptr + len));
      return OK;
    },
    proc_exit(code = 0) {
      throw new Exit(code);
    },
  };
  const instance = await WebAssembly.instantiate(module, {
    wasi_snapshot_preview1: new Proxy(wasi, { get: (target, name: string) => target[name] ?? (() => NOSYS) }),
  });
  memory = instance.exports.memory as WebAssembly.Memory;
  const start = performance.now();
  let code = 0;
  try {
    (instance.exports._start as () => void)();
  } catch (e) {
    if (!(e instanceof Exit)) throw e;
    code = e.code;
  }
  return { code, stdout: join(out), stderr: new TextDecoder().decode(join(err)), ms: performance.now() - start };
}
