/**
 * Just enough WASI preview1 to run the site's two programs as commands: standard input, output and
 * error, random bytes, the time and exit. There are no files and no network, and any other call is refused.
 */
const OK = 0;
const BADF = 8;
const FAULT = 21;
const INVAL = 28;
const NOSYS = 52;
const OVERFLOW = 61;
const MAX_RANDOM = 65_536;
const MAX_U32 = 0xffff_ffff;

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
  const hasRoom = (ptr: number, size: number) => (ptr >>> 0) + size <= memory.buffer.byteLength;
  const slice = (ptr: number, len: number): Uint8Array | undefined => {
    const start = ptr >>> 0;
    const size = len >>> 0;
    if (start + size > memory.buffer.byteLength) return undefined;
    return new Uint8Array(memory.buffer, start, size);
  };
  /** The buffers a vectored read or write names, or undefined if any table entry or buffer escapes linear memory. */
  const buffers = (list: number, count: number): Uint8Array[] | undefined => {
    const base = list >>> 0;
    const n = count >>> 0;
    const buf = memory.buffer;
    if (base + n * 8 > buf.byteLength) return undefined;
    const dv = new DataView(buf);
    const out: Uint8Array[] = [];
    for (let i = 0; i < n; i++) {
      const ptr = dv.getUint32(base + i * 8, true);
      const len = dv.getUint32(base + i * 8 + 4, true);
      if (ptr + len > buf.byteLength) return undefined;
      out.push(new Uint8Array(buf, ptr, len));
    }
    return out;
  };
  const none = (count = 0, size = 0) => {
    if (!hasRoom(count, 4) || !hasRoom(size, 4)) return FAULT;
    const dv = view();
    dv.setUint32(count >>> 0, 0, true);
    dv.setUint32(size >>> 0, 0, true);
    return OK;
  };
  const wasi: Record<string, Call> = {
    args_sizes_get: none,
    args_get: () => OK,
    environ_sizes_get: none,
    environ_get: () => OK,
    fd_write(fd = 0, list = 0, count = 0, total = 0) {
      if (fd !== 1 && fd !== 2) return BADF;
      if (!hasRoom(total, 4)) return FAULT;
      const listBufs = buffers(list, count);
      if (!listBufs) return FAULT;
      let sum = 0;
      for (const b of listBufs) {
        sum += b.length;
        if (sum > MAX_U32) return OVERFLOW;
      }
      let n = 0;
      for (const b of listBufs) {
        if (b.length) io.write(fd === 1 ? "out" : "err", b);
        n += b.length;
      }
      if (!hasRoom(total, 4)) return FAULT;
      view().setUint32(total >>> 0, n, true);
      return OK;
    },
    fd_read(fd = 0, list = 0, count = 0, total = 0) {
      if (fd !== 0) return BADF;
      if (!hasRoom(total, 4)) return FAULT;
      const listBufs = buffers(list, count);
      if (!listBufs) return FAULT;
      let n = 0;
      for (const b of listBufs) {
        if (!b.length) continue;
        const room = MAX_U32 - n;
        const target = b.length > room ? b.subarray(0, room) : b;
        const got = io.read(target);
        if (!Number.isInteger(got) || got < 0 || got > target.length) {
          throw new RangeError(`WASI io.read returned invalid count ${got} for ${target.length}-byte buffer`);
        }
        n += got;
        if (got < target.length || n === MAX_U32) break;
      }
      if (!hasRoom(total, 4)) return FAULT;
      view().setUint32(total >>> 0, n, true);
      return OK;
    },
    random_get(ptr = 0, len = 0) {
      const out = slice(ptr, len);
      if (!out) return FAULT;
      for (let off = 0; off < out.length; off += MAX_RANDOM) {
        crypto.getRandomValues(out.subarray(off, Math.min(out.length, off + MAX_RANDOM)));
      }
      return OK;
    },
    clock_time_get: ((clock: number, _precision: bigint, at: number) => {
      const id = clock >>> 0;
      if (id > 3) return INVAL;
      if (!hasRoom(at, 8)) return FAULT;
      const us = id === 0 ? performance.timeOrigin + performance.now() : performance.now();
      view().setBigUint64(at >>> 0, BigInt(Math.max(0, Math.round(us * 1000))) * 1000n, true);
      return OK;
    }) as unknown as Call,
    proc_exit(code = 0) {
      throw new Exit(code >>> 0);
    },
  };
  const instance = await WebAssembly.instantiate(module, {
    wasi_snapshot_preview1: new Proxy(wasi, {
      get: (target, name) => (typeof name === "string" && Object.hasOwn(target, name) ? target[name] : () => NOSYS),
    }),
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
