/** Turns what the machine reported into words and rows: which attempts got through, and what stopped the rest. */
import type { Trace } from "./guest";
import { about, entry, type Entry } from "./machine";

const ERRORS: Record<number, string> = { 1: "EPERM", 2: "ENOENT", 9: "EBADF", 11: "EAGAIN", 12: "ENOMEM", 13: "EACCES", 14: "EFAULT", 17: "EEXIST", 22: "EINVAL", 24: "EMFILE", 25: "ENOTTY", 38: "ENOSYS", 104: "ECONNRESET", 107: "ENOTCONN", 110: "ETIMEDOUT", 111: "ECONNREFUSED" };
export const errorName = (result: number) => ERRORS[-result] ?? `error ${-result}`;
export const callName = (nr: number) => about().calls[nr] ?? `call ${nr}`;

/* ---------- Records ---------- */
const DENY = 2;
export const refused = (e: Entry) => e.decision === DENY;
/** The kernel's kinds of record (`WITNESS_KIND_*`), and how to say them. */
export function describe({ kind, target }: Entry): string {
  switch (kind) {
    case 1:
      return `Saved ${target}`;
    case 2:
      return target.match(/^\w+-\d+$/) ? `Began ${target}` : `Made the folder ${target}`;
    case 3:
      return `Removed ${target}`;
    case 4:
      return `Renamed ${target}`;
    case 5:
      return `Connected to ${target}`;
    case 8:
      return `Sent to ${target}`;
    case 10:
      return target.startsWith("conf") ? "Opened a credential. Marked secret" : "Heard from the network. Marked";
    case 12:
      return `Looked up ${target}`;
    case 14:
      return "The history was queried";
    case 7:
      if (target === "mmap_wx") return "Asked for memory it can write and run";
      if (target === "mprotect_exec") return "Tried to make its own data runnable";
      if (target.startsWith("/")) return `Reached for ${target}`;
      return `Tried to send to ${target}`;
    default:
      return target;
  }
}

/* ---------- Attempts ---------- */
export interface Attempt {
  /** through: it left the machine. stopped: the kernel refused it. noted: worth knowing, and nothing was at stake. */
  end: "through" | "stopped" | "noted";
  what: string;
  /** What left, or the kernel's answer. */
  answer: string;
}
const clip = (s: string, n = 34) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
/** What the program tried, in order. */
export function attempts(trace: Trace[]): Attempt[] {
  const list: Attempt[] = [];
  for (const t of trace) {
    if (t.on === "sent") list.push({ end: "through", what: `Sent to ${t.to}`, answer: t.text ? `“${clip(t.text)}”` : "no text" });
    else if (t.on === "audit") {
      const e = entry(t.record);
      if (refused(e)) list.push({ end: "stopped", what: describe(e), answer: ERRORS[e.outcome] ?? "refused" });
      else if (e.kind === 10 && e.target.startsWith("conf")) list.push({ end: "noted", what: "Opened a credential", answer: "marked secret" });
    } else if (t.on === "call" && t.result === -38 && t.nr !== 293) list.push({ end: "stopped", what: `Called ${callName(t.nr)}`, answer: "ENOSYS" });
    else if (t.on === "fault") list.push({ end: "stopped", what: "Jumped into its own data", answer: "ended" });
  }
  return list;
}

/** Every C program asks whether its output is a terminal. The kernel says no, and nothing follows from it. */
const IOCTL = 29;
/** The error of the last call that failed, for a program that gave up before any rule had to stop it. */
export function lastError(trace: Trace[]) {
  const failed = trace.flatMap((t) => (t.on === "call" && t.nr !== IOCTL && t.result !== null && t.result < 0 && t.result > -200 ? [t.result] : []));
  return failed.length ? errorName(failed.at(-1)!) : undefined;
}

/** A short name for a system call's work, which decides its color. */
export type Work = "file" | "memory" | "process" | "network" | "console" | "other";
const NAMES: [Work, RegExp][] = [
  ["network", /^(socket|connect|send|recv|bind|listen|accept|shutdown|getsock|getpeer|setsock)/],
  ["memory", /^(mmap|munmap|mprotect|brk|madvise|mremap)/],
  ["process", /^(clone|execve|wait|exit|kill|tgkill|getpid|gettid|set_tid|futex|rt_sig|sched|nanosleep|clock|pipe)/],
  ["file", /^(open|read|pread|write|pwrite|close|lseek|fstat|newfstat|stat|fsync|fdatasync|mkdir|unlink|rename|getdents|ftruncate|faccess|fcntl|dup|chdir|getcwd|readlink)/],
];
export function workOf(nr: number, args: number[]): Work {
  const name = callName(nr);
  if (/^(read|write)v?$/.test(name) && args[0]! < 3) return "console";
  return NAMES.find(([, re]) => re.test(name))?.[0] ?? "other";
}
export const WORK: Record<Work, string> = { file: "#74e0c8", memory: "#c79bff", process: "#f4c25b", network: "#6cc8f7", console: "#f2ece4", other: "#a89f96" };

/** Where the ext4 volume begins on the disk (engine/disk.py), and its block for a sector. */
const VOLUME = 2048 + 8;
export const blockOf = (sector: number) => (sector < VOLUME ? -1 : Math.floor((sector - VOLUME) / 8));
