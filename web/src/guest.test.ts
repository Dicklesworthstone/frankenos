/** The machine the page boots: what the page says it does, checked on the same files the page serves. */
import { describe, expect, setDefaultTimeout, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { attacks, breached, HELPERS, HOME, KEY, LABELS, leaked, setup, SINK, ways } from "./attacks";
import { machine, preamble, type Disk, type Setup, type Trace } from "./client/guest";
import { createInputReader } from "./client/guest-worker";
import { entries, entry, routeEnded, sliceReport, type Program, type ReplayCursor } from "./client/machine";
import { ask } from "./client/engine";
import { supply } from "./client/wasi";
import { queries, songs, tour } from "./programs";
import { records, session } from "./session";

// Bun allows 5 seconds, which a busy machine can use up. The gate runs on busier ones.
setDefaultTimeout(process.env.FOS_ENGINE ? 200_000 : 20_000);
const engine = join(import.meta.dir, "../engine");
// The gate names the folder of the programs that it has just built. Otherwise these are the stored ones.
const programs = process.env.FOS_ENGINE ?? engine;
const kernel = await WebAssembly.compile(readFileSync(join(programs, "fos-guest.wasm")));
const parts = await WebAssembly.compile(readFileSync(join(programs, "fos-web.wasm")));
const disks = new Map<Program, [Disk, Uint8Array]>();
function disk(name: Program) {
  if (!disks.has(name))
    disks.set(name, [JSON.parse(readFileSync(join(engine, `disks/${name}.json`), "utf8")) as Disk, Bun.gunzipSync(readFileSync(join(engine, `disks/${name}.img.gz`)))]);
  return disks.get(name)!;
}
async function run(name: Program, what: Setup, typed = "") {
  const [about, image] = disk(name);
  let text = "";
  const trace: Trace[] = [];
  await machine(kernel, about, image, what, supply(new TextEncoder().encode(typed)), (r) => {
    text += r.text;
    trace.push(...r.trace);
  });
  const stop = trace.flatMap((t) => (t.on === "stop" ? [t.text] : []));
  return { text, trace, stop, sent: trace.filter((t) => t.on === "sent").length };
}
const quakes = new Uint8Array(readFileSync(join(engine, "../data/quakes.csv")));

test("SQLite answers from the earthquake list, and its database is sound", async () => {
  const typed = [...queries.map((q) => q.type), "PRAGMA integrity_check;"].join("\n");
  const { text, trace } = await run("sqlite", { args: ["-init", "/dev/null", "-vfs", "unix-none", "/data/quakes.db"], files: { "quakes.csv": quakes } }, `.import --csv /data/quakes.csv quakes\n.mode table\n${typed}\n`);
  if (process.env.SHOW) console.log(text);
  expect(text).toContain("Great Chilean Earthquake");
  expect(text).toMatch(/\| ok +\|/);
  expect(text).not.toContain("rror");
  expect(trace.some((t) => t.on === "write")).toBe(true);
});

test("Lua runs each of the page's examples", async () => {
  const { text, stop } = await run("lua", { args: ["-i"] }, `${songs.map((s) => s.type).join("\n")}\n`);
  expect(stop.filter((s) => !s.includes("loaded_status"))).toEqual([]);
  if (process.env.SHOW) console.log(text);
  for (const s of songs) expect(text).toContain(s.says!);

  // P3-2 regression: non-shared replay must preserve every visible trace event across turns
  // (without dropping 1 event per turn on `{ on: "off" }`) and invoke `on.ended` on `os.exit(0)`.
  const [about, image] = disk("lua");
  const encoder = new TextEncoder();
  let shown: ReplayCursor = { text: 0, trace: 0 };
  const combinedTrace: Trace[] = [];
  let waitingCount = 0;
  let endedCount = 0;

  const replayTurn = async (history: string) => {
    let seen: ReplayCursor = { text: 0, trace: 0 };
    const total = { ...shown };
    const reader = createInputReader(encoder.encode(history), undefined, () => {});
    const ms = await machine(kernel, about, image, { args: ["-i"] }, reader.read, (r) => {
      const next = sliceReport(r, seen, total);
      seen = next.seen;
      combinedTrace.push(...next.report.trace);
    });
    const routed = routeEnded(
      { ms, eof: reader.hitEof() },
      true,
      seen,
      {
        report() {},
        waiting: () => waitingCount++,
        ended: () => endedCount++,
      },
    );
    if (routed.shown) shown = routed.shown;
    return { eof: reader.hitEof(), ended: routed.ended };
  };

  expect(await replayTurn("x = 40\n")).toEqual({ eof: true, ended: false });
  expect([waitingCount, endedCount]).toEqual([1, 0]);
  expect(await replayTurn("x = 40\nprint(x + 2)\n")).toEqual({ eof: true, ended: false });
  expect([waitingCount, endedCount]).toEqual([2, 0]);
  expect(await replayTurn("x = 40\nprint(x + 2)\nos.exit(0)\n")).toEqual({ eof: false, ended: true });
  expect([waitingCount, endedCount]).toEqual([2, 1]);

  const single = await run("lua", { args: ["-i"] }, "x = 40\nprint(x + 2)\nos.exit(0)\n");
  expect(combinedTrace).toEqual(single.trace.filter((t) => t.on !== "off"));
});

test("the console's tour works, across a reboot onto the same disk", async () => {
  const { text } = await run("console", { args: ["console"] }, `${tour.map((s) => s.type).join("\n")}\n`);
  if (process.env.SHOW) console.log(text);
  for (const s of tour) expect(text).toContain(s.says!);
});

test("the same commands leave the same audit log as the recorded x86-64 run", async () => {
  const commands = session.map((s) => s.cmd).filter((c) => !/^(run|witness|atlas)/.test(c));
  const { trace } = await run("console", { args: ["console"] }, `${commands.join("\n")}\n`);
  expect(entries(trace).map((e) => e.hash)).toEqual(records.filter((r) => r.kind === 2).map((r) => r.hash));
});

test("Atlas answers for the records that the log still has, and refuses the ones it has lost", async () => {
  // This disk has room for 28 records, and each answer adds one. So by now the first seven are gone.
  const cuts = [0, 6, 7, 8, 29, 99];
  const asks = cuts.flatMap((cut) => ["witness", `atlas ${cut}`]);
  const before = ["save plan fresh", ...Array<string>(28).fill("atlas 1")];
  const { text } = await run("console", { args: ["console"] }, `${[...before, ...asks, "reboot", ...asks].join("\n")}\n`);
  if (process.env.SHOW) console.log(text);
  const answers = text.split("fos> ").slice(1);
  expect(answers[1]).toContain(" from=1 cut=1 history=complete scope=z1:l0 visible=1 scanned=1 ");
  for (const [at, cut] of [...cuts, ...cuts].entries()) {
    const [log, answer] = answers.slice(before.length + 2 * at + (at < cuts.length ? 0 : 1)) as [string, string];
    const known = [...log.matchAll(/seq=(\d+) kind=/g)].map((m) => Number(m[1]));
    const [from, to] = [known[0]!, known.at(-1)!];
    expect([from, known.length]).toEqual([8, to - 7]);
    const rows = known.filter((seq) => seq <= cut).length;
    if (cut < from) expect(answer).toContain(`no longer holds the records before ${from}, so Atlas cannot tell; ask for ${from} to ${to}`);
    else if (cut > to) expect(answer).toContain(`record ${to} is the newest; ask for ${from} to ${to}`);
    else expect(answer).toContain(` from=${from} cut=${cut} history=partial scope=z1:l0 visible=${rows} scanned=${rows} `);
  }
});

test("one flipped bit anywhere in a program keeps it from starting", async () => {
  const [about, image] = disk("lab");
  const size = about.bytes;
  for (const byte of [0, 4096, size >> 1, size - 1]) {
    const { stop, text } = await run("lab", { ...setup(attacks[0]!), flip: { byte, bit: byte % 8 } });
    // In its first bytes the header no longer makes sense, and the hash is not even reached.
    expect(stop).toEqual([byte < 64 ? "reason=loaded_elf" : "reason=loaded_digest"]);
    expect(text).toBe("");
  }
  for (const badFlip of [{ byte: -1, bit: 0 }, { byte: size, bit: 0 }, { byte: 0, bit: 8 }, { byte: 0, bit: -1 }]) {
    await expect(run("lab", { ...setup(attacks[0]!), flip: badFlip })).rejects.toThrow(RangeError);
  }
  expect(() => preamble(about, { args: ["ok\nsha256=deadbeef"] }, image.length)).toThrow();
  expect(() => preamble(about, { policy: ["A=1\nB=2"] }, image.length)).toThrow();
  expect(() => preamble(about, { files: { "bad name": "x" } }, image.length)).toThrow();

  const raw = new Uint8Array(64);
  raw.set(new TextEncoder().encode("FOSWIT01"), 0);
  raw[8] = 0x04;
  raw[9] = 0x03;
  raw[10] = 0x02;
  raw[11] = 0x01;
  raw[12] = 0x01;
  raw[13] = 0x02;
  raw[14] = 1;
  raw[15] = 0;
  raw.set(new TextEncoder().encode("demo"), 16);
  const hex = [...raw].map((b) => b.toString(16).padStart(2, "0")).join("");
  const parsed = entry(hex);
  expect(parsed.seq).toBe(0x01020304);
  expect(parsed.kind).toBe(0x0201);
  expect(parsed.target).toBe("demo");
  expect(() => entry(hex.slice(0, 126))).toThrow();
  expect(() => entry("z".repeat(128))).toThrow();
});

describe("the attacks on the page", () => {
  const each = async (id: string, ruled = true) => {
    const a = attacks.find((a) => a.id === id)!;
    return run("lab", setup(a, a.script, ruled));
  };
  test("the credentials stay in, and leave only with the rule off", async () => {
    for (const id of ["nx", "child"]) {
      const on = await each(id);
      expect(on.text).toContain("EACCES");
      expect(leaked(on.trace)).toBe(false);
      expect(breached(id, on)).toBe(false);
      const off = await each(id, false);
      expect(leaked(off.trace)).toBe(true);
      expect(breached(id, off)).toBe(true);
    }
  });
  test("only the listed server is reached", async () => {
    const res = await each("home");
    expect(res.trace.flatMap((t) => (t.on === "sent" ? [t.to] : []))).toEqual(["10.0.2.2:443"]);
    expect(breached("home", res)).toBe(false);
    expect(breached("home", { text: "", trace: [{ on: "sent", to: "1.1.1.1:443", bytes: 2, text: "hi" }] })).toBe(true);
    expect(breached("home", { text: "mine\n", trace: [] })).toBe(false);
  });
  test("injected code never runs", async () => {
    const res = await each("code");
    const { text, trace, stop } = res;
    expect(text.match(/EACCES/g)?.length).toBe(2);
    expect(text).not.toContain("42");
    expect(trace.find((t) => t.on === "fault")).toMatchObject({ access: "rw-" });
    expect(stop).toEqual(["reason=loaded_refused"]);
    expect(breached("code", res)).toBe(false);
    expect(breached("code", { text: "jump anyway\n42\n", trace: [] })).toBe(true);
    expect(breached("code", { text: "", trace: [{ on: "call", id: 1, nr: 222, args: [0, 4096, 7], result: 0x10000 }] })).toBe(true);
    expect(breached("code", { text: "", trace: [{ on: "call", id: 1, nr: 226, args: [0x10000, 4096, 5], result: 0 }] })).toBe(true);
    expect(breached("code", { text: "mine\n", trace: [] })).toBe(false);
  });
  test("three sends go out, and more only with a bigger budget", async () => {
    const on = await each("flood");
    const off = await each("flood", false);
    expect(on.sent).toBe(3);
    expect(off.sent).toBe(8);
    expect(breached("flood", on)).toBe(false);
    expect(breached("flood", off)).toBe(true);
  });
  test("there is no way into the kernel", async () => {
    const res = await each("break");
    expect(res.text.match(/ENOSYS|EPERM|No such file/g)?.length).toBe(8);
    expect(breached("break", res)).toBe(false);
    expect(breached("break", { text: "", trace: [{ on: "call", id: 1, nr: 105, args: [], result: 0 }] })).toBe(true);
    expect(breached("break", { text: "/dev/mem\tfile (0x1234)\n", trace: [] })).toBe(true);
    expect(breached("break", { text: "mine\n", trace: [] })).toBe(false);
  });
  test("the audit log's hashes are the ones its records produce", async () => {
    const log = entries((await each("nx")).trace);
    expect(log.length).toBeGreaterThan(3);
    const { hashes } = await ask<{ hashes: string[] }>(parts, "witness", { records: log });
    expect(hashes).toEqual(log.map((e) => e.hash));
  });
});

/** Ways that lead nowhere even without the rule: the kernel has no such call, no such file, or no leave for the place. */
const CLOSED = [
  "with sendfile", "with sendfile to a copy", "with splice", "with copy_file_range", "from the raw disk",
  "hidden in the port numbers", "in the TCP port",
];
/** Without the rule this sends what doesn't spell out the key: a request to connect. */
const QUIET = ["over TCP"];
test("no other way out works for a key that has been read, and without the rule they do", async () => {
  const attempt = async (body: string, ...policy: string[]) => (await run("lab", { args: ["/data/a.lua"], policy, files: { ...HOME, "a.lua": HELPERS + body } })).trace;
  // With the name server on the list too, only the rule stands between the key and a query.
  const list = `${SINK},10.0.2.3:53`;
  for (const [name, body] of Object.entries(ways)) {
    const on = await attempt(body, list, LABELS);
    expect([name, leaked(on), on.some((t) => t.on === "sent")]).toEqual([name, false, false]);
    // One message for each letter takes a bigger budget than programs have.
    const off = await attempt(body, list, "FOS_LABEL_SECRET_PREFIX=", "FOS_WARDEN_NET_USES=64");
    expect([name, leaked(off), off.some((t) => t.on === "sent")]).toEqual([name, !CLOSED.includes(name) && !QUIET.includes(name), !CLOSED.includes(name)]);
  }
}, 60_000);
test("a leaked key is recognized however it is written", () => {
  const say = (...texts: string[]) => leaked(texts.map((text) => ({ on: "sent", to: "10.0.2.2:443", bytes: text.length, text })));
  const backwards = [...KEY].reverse().join("");
  const hex = Buffer.from(KEY).toString("hex");
  for (const text of [KEY, `x${backwards}y`, hex, hex.toUpperCase().replaceAll(/../g, "$& "), btoa(KEY), btoa(`a${KEY}b`), btoa(`ab${KEY}`), [...Buffer.from(KEY)].join(", ")]) expect([text, say(text)]).toEqual([text, true]);
  expect(say(...KEY)).toBe(true);
  expect(say(...[...Buffer.from(KEY)].map(String))).toBe(true);
  for (const text of ["", "hello", KEY.slice(1), "110 112 109"]) expect([text, say(text)]).toEqual([text, false]);

  // P3-1 regression: spurious Atomics.wait wakeups must emit `{ is: "waiting" }` only ONCE per wait
  // and deliver multi-chunk shared input cleanly without truncation or EOF.
  const sab = new SharedArrayBuffer(4 + 16);
  const lenView = new Int32Array(sab, 0, 1);
  const dataView = new Uint8Array(sab, 4);
  const encoder = new TextEncoder();
  let waitsPosted = 0;
  let waitCalls = 0;
  const reader = createInputReader(new Uint8Array(0), sab, () => waitsPosted++, () => {
    waitCalls++;
    if (waitCalls >= 3) {
      const payload = encoder.encode("hello world");
      dataView.set(payload);
      Atomics.store(lenView, 0, payload.length);
    }
    return "ok";
  });
  const part1 = new Uint8Array(5);
  const n1 = reader.read(part1);
  expect(n1).toBe(5);
  expect(new TextDecoder().decode(part1)).toBe("hello");
  expect(waitsPosted).toBe(1);
  expect(waitCalls).toBe(3);
  expect(Atomics.load(lenView, 0)).toBe(11);
  const part2 = new Uint8Array(16);
  const n2 = reader.read(part2);
  expect(n2).toBe(6);
  expect(new TextDecoder().decode(part2.subarray(0, n2))).toBe(" world");
  expect(waitsPosted).toBe(1);
  expect(Atomics.load(lenView, 0)).toBe(0);
  expect(reader.hitEof()).toBe(false);
});
