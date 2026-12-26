/** Numbers the page states, read from the repository each time the site is built. */
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";

const repo = resolve(import.meta.dir, "../..");
const read = (path: string) => readFileSync(join(repo, path), "utf8");
interface Row {
  [key: string]: unknown;
}
const toml = (path: string) => Bun.TOML.parse(read(path)) as Record<string, Row[]>;

/* ---------- The boot image's packages ---------- */
const lock = read("crates/frame/fos-boot/Cargo.lock");
export const packages = lock.match(/^name = /gm)!.length;
export const thirdParty = lock.match(/^source = /gm)?.length ?? 0;

/* ---------- The unsafe ledger ---------- */
const ledger = toml("registries/unsafe_ledger.toml").sites!;
export const unsafeSites = ledger.length;

/* ---------- Linux system calls ---------- */
export interface Call {
  name: string;
  family: string;
  x86: number | null;
  arm: number | null;
  /** In the guest, each case of it that a real Linux was asked too got the same answer. */
  answered: boolean;
}
const FAMILIES: [name: string, groups: string[]][] = [
  ["Files", ["file_io", "paths_metadata", "xattr", "mounts", "durability", "file_locks", "change_notification", "memory_files"]],
  ["Memory", ["memory"]],
  ["Processes", ["process", "identity_exit", "threads", "futex", "scheduling", "sessions_terminals", "debugging"]],
  ["Signals and time", ["signals", "clocks_timers"]],
  ["Waiting and pipes", ["readiness", "event_descriptors", "io_uring", "pipes"]],
  ["Network", ["sockets"]],
  ["Identity and limits", ["credentials", "limits_info", "sandboxing", "namespaces"]],
  ["Shared-memory IPC", ["sysv_posix_ipc"]],
  ["Refused by design", ["refused_by_design"]],
  ["Everything else", ["unclassified_absent"]],
];
/** What a guest was asked, by `call` or `call:case`. The cases in `open` still differ from Linux. */
interface Answers {
  open: string[];
  rows: { [row: string]: unknown };
}
const { x86_64, aarch64 } = JSON.parse(read("registries/linux_tier0.json")) as { x86_64: Answers; aarch64: Answers };
const called = (rows: string[]) => new Set(rows.map((row) => row.split(":")[0]!));
const same = called(Object.keys({ ...x86_64.rows, ...aarch64.rows })).difference(called([...x86_64.open, ...aarch64.open]));
export const calls: Call[] = toml("registries/linux_abi.toml").syscalls!.map((s) => {
  const family = FAMILIES.find(([, groups]) => groups.includes(s.group as string));
  if (!family) throw Error(`No family for the system call group ${s.group}`);
  return {
    name: s.name as string,
    family: family[0],
    x86: (s.x86_64_nr as number) ?? null,
    arm: (s.aarch64_nr as number) ?? null,
    answered: same.has(s.name as string),
  };
});
export const families = FAMILIES.map(([name]) => name);
export const answered = calls.filter((c) => c.answered).length;
if (answered < 80) throw Error(`Only ${answered} system calls found in the Tier 0 record. Has its form changed?`);

/* ---------- The differential campaign ---------- */
const refine = read("crates/lab/fos-refine/src/lib.rs");
const constant = (name: string) => Number(refine.match(new RegExp(`const ${name}: \\w+ = ([\\d_]+)`))![1]!.replaceAll("_", ""));
export const campaignOps = constant("OBJECTS_V1_SEEDS") * constant("OBJECTS_V1_STEPS");

/* ---------- The machine in the page ---------- */
export const guest = {
  /** Bytes of the kernel and the computer under it, compiled. */
  kernel: statSync(join(repo, "web/engine/fos-guest.wasm")).size,
  quakes: read("web/data/quakes.csv").trim().split("\n").length - 1,
};

/* ---------- The interface definition the compiler figure starts from ---------- */
export const lease = read("nerve/lease.nerve");

/* ---------- The workspace: its crates, how big they are, and where the unsafe code is ---------- */
export interface Site {
  at: string;
  why: string;
}
export interface Crate {
  name: string;
  /** Lines of Rust, tests included. */
  lines: number;
  unsafe: Site[];
}
function lines(dir: string): number {
  let n = 0;
  for (const f of readdirSync(join(repo, dir), { withFileTypes: true })) {
    if (f.name === "target") continue;
    const path = `${dir}/${f.name}`;
    if (f.isDirectory()) n += lines(path);
    else if (f.name.endsWith(".rs")) n += read(path).split("\n").length - 1;
  }
  return n;
}
export const crates = Object.fromEntries(
  ["frame", "nucleus", "drivers", "services", "lab", "tools"].map((group) => [
    group,
    readdirSync(join(repo, "crates", group), { withFileTypes: true })
      .filter((d) => d.isDirectory() && readdirSync(join(repo, "crates", group, d.name)).includes("Cargo.toml"))
      .map((d): Crate => {
        const dir = `crates/${group}/${d.name}`;
        return {
          name: d.name,
          lines: lines(dir),
          unsafe: ledger
            .filter((s) => (s.path as string).startsWith(`${dir}/`))
            .map((s) => {
              if (typeof s.item !== "string") throw Error(`The unsafe ledger does not name the item of ${s.id as string}.`);
              return { at: `${(s.path as string).slice(dir.length + 1)} ${s.item}`, why: s.safety_invariant as string };
            }),
        };
      })
      .sort((a, b) => b.lines - a.lines),
  ]),
) as Record<"frame" | "nucleus" | "drivers" | "services" | "lab" | "tools", Crate[]>;
export const allCrates = Object.values(crates).flat();
if (allCrates.reduce((n, c) => n + c.unsafe.length, 0) !== unsafeSites) throw Error("The unsafe ledger names a file outside crates/.");
for (const [group, list] of Object.entries(crates))
  if (group !== "frame" && list.some((c) => c.unsafe.length)) throw Error(`${group} now has unsafe code. Update the page's claim that only Frame does.`);

/* ---------- The gates ---------- */
/** Work items the tracker files under each gate. Closing them all is necessary for the gate and not sufficient. */
export const gateWork = (() => {
  const count = new Map(["G0", "G1", "G2", "G3", "G4", "G5"].map((g) => [g, { closed: 0, all: 0 }]));
  for (const line of read(".beads/issues.jsonl").split("\n")) {
    if (!line) continue;
    const issue = JSON.parse(line) as { status: string; labels?: string[] };
    for (const label of issue.labels ?? []) {
      const g = count.get(label);
      if (!g) continue;
      g.all++;
      if (issue.status === "closed") g.closed++;
    }
  }
  return count;
})();
export const invariants = toml("registries/invariants.toml").invariants!.length;

/* ---------- The exit codes ---------- */
/** From the dictionary in appendix D.2 of the plan. Codes without a class are reserved. */
export const exitCodes: [code: number, name: string][] = [
  ...read("COMPREHENSIVE_PLAN_FOR_FRANKENOS.md")
    .split("### D.2 The exit-code dictionary")[1]!
    .split("\n### ")[0]!
    .matchAll(/^\| (\d+) \| `(\w+)` \|/gm),
].map((m) => [Number(m[1]), m[2]!]);
