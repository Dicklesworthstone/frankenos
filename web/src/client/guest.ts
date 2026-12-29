/**
 * The virtual machine's side of the page: how a boot is described, what the machine reports, and the
 * loop that runs one. It works the same in a worker (guest-worker.ts) and in the tests.
 */
import { start, supply } from "./wasi";

/** What the page knows about a disk before it fetches it (engine/disk.py). */
export interface Disk {
  /** The program's path on the disk's volume. */
  path: string;
  sha256: string;
  bytes: number;
  /** Where the program lies in the image. */
  at: number;
}
export interface Setup {
  args?: string[];
  /** Lines of the release file, which carries the policy the kernel enforces. */
  policy?: string[];
  /** Files the kernel writes to its volume first, seen by programs under /data. */
  files?: Record<string, string | Uint8Array>;
  /** Flips one bit of the program on the disk. */
  flip?: { byte: number; bit: number };
}
/** One line of the machine's trace (engine/src/bin/guest/trace.rs). */
export type Trace =
  | { on: "start" | "gone"; id: number }
  | { on: "fork"; id: number; parent: number }
  | { on: "call"; id: number; nr: number; args: number[]; result: number | null }
  | { on: "fault"; id: number; pc: number; at: number; access: string; undefined: boolean }
  | { on: "read"; sector: number; count: number }
  | { on: "write"; sector: number }
  | { on: "flush" | "off" }
  | { on: "ran"; count: number }
  | { on: "sent"; to: string; bytes: number; text: string }
  | { on: "audit"; record: string }
  | { on: "disk" | "kernel" | "exit" | "stop"; text: string };
/** What came out of the machine since the last report. */
export interface Report {
  text: string;
  trace: Trace[];
}

const encode = (s: string) => new TextEncoder().encode(s);

/** Everything the machine reads before the console: header, pin, release file, files. */
export function preamble(disk: Disk, setup: Setup, image: number) {
  const assertLine = (label: string, value: string) => {
    if (/[\r\n\0]/.test(value)) throw new Error(`Invalid control character in ${label}`);
  };
  assertLine("disk.path", disk.path);
  assertLine("disk.sha256", disk.sha256);
  for (const a of setup.args ?? []) assertLine("setup.args", a);
  for (const line of setup.policy ?? []) assertLine("setup.policy", line);
  const pin = encode(`path=${disk.path}\nsha256=${disk.sha256}\n${(setup.args ?? []).map((a) => `arg=${a}\n`).join("")}`);
  const release = encode(["NAME=FrankenOS", "ID=frankenos", ...(setup.policy ?? []), ""].join("\n"));
  const files = Object.entries(setup.files ?? {}).flatMap(([path, data]) => {
    if (!path || /[\s\0]/.test(path)) throw new Error(`Invalid file path in setup.files: ${JSON.stringify(path)}`);
    const body = typeof data === "string" ? encode(data) : data;
    return [encode(`${path} ${body.length}\n`), body];
  });
  const size = files.reduce((n, f) => n + f.length, 0);
  return [encode(`FOS ${pin.length} ${release.length} ${size} ${image}\n`), pin, release, ...files];
}

/**
 * Runs the machine until its program ends. `typed` gives console input once the machine asks for it,
 * and may block. `report` gets output as it comes, at most every 30 ms, and always before the machine
 * waits for input.
 */
export async function machine(
  module: WebAssembly.Module,
  disk: Disk,
  image: Uint8Array,
  setup: Setup,
  typed: (into: Uint8Array) => number,
  report: (r: Report) => void,
) {
  if (setup.flip) {
    const { byte, bit } = setup.flip;
    const at = disk.at + byte;
    if (!Number.isInteger(byte) || byte < 0 || byte >= disk.bytes || !Number.isInteger(at) || at < 0 || at >= image.length) {
      throw new RangeError(`Flip byte offset ${byte} out of range for ${disk.bytes}-byte program at ${disk.at}`);
    }
    if (!Number.isInteger(bit) || bit < 0 || bit > 7) {
      throw new RangeError(`Flip bit index ${bit} out of range 0..7`);
    }
    image = image.slice();
    image[at]! ^= 1 << bit;
  }
  const given = supply(...preamble(disk, setup, image.length), image);
  const out = new TextDecoder();
  const err = new TextDecoder();
  let [text, partial] = ["", ""];
  let trace: Trace[] = [];
  let last = performance.now();
  const flush = () => {
    if (text || trace.length) report({ text, trace });
    [text, trace, last] = ["", [], performance.now()];
  };
  const pushTrace = (chunk: string, final = false) => {
    const lines = (partial + chunk).split("\n");
    partial = final ? "" : lines.pop()!;
    for (const line of lines) {
      if (!line) continue;
      trace.push(JSON.parse(line) as Trace);
    }
  };
  const { ms } = await start(module, {
    read(into) {
      const n = given(into);
      if (n) return n;
      flush();
      return typed(into);
    },
    write(to, bytes) {
      if (to === "out") text += out.decode(bytes, { stream: true });
      else pushTrace(err.decode(bytes, { stream: true }));
      if (performance.now() - last > 30) flush();
    },
  });
  text += out.decode();
  pushTrace(err.decode(), true);
  flush();
  return ms;
}
