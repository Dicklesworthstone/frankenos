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
  const pin = encode(`path=${disk.path}\nsha256=${disk.sha256}\n${(setup.args ?? []).map((a) => `arg=${a}\n`).join("")}`);
  const release = encode(["NAME=FrankenOS", "ID=frankenos", ...(setup.policy ?? []), ""].join("\n"));
  const files = Object.entries(setup.files ?? {}).flatMap(([path, data]) => {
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
    image = image.slice();
    image[disk.at + setup.flip.byte]! ^= 1 << setup.flip.bit;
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
  const { ms } = await start(module, {
    read(into) {
      const n = given(into);
      if (n) return n;
      flush();
      return typed(into);
    },
    write(to, bytes) {
      if (to === "out") text += out.decode(bytes, { stream: true });
      else {
        const lines = (partial + err.decode(bytes, { stream: true })).split("\n");
        partial = lines.pop()!;
        for (const line of lines) trace.push(JSON.parse(line) as Trace);
      }
      if (performance.now() - last > 30) flush();
    },
  });
  flush();
  return ms;
}
