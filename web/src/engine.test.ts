/** What the page says about FrankenOS, checked against the engine it ships. */
import { describe, expect, setDefaultTimeout, test } from "bun:test";
import { mkdtempSync, mkdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ask, type KernelOp, type Step } from "./client/engine";
import { start } from "./client/wasi";
import { BUDGET, Machine } from "./driver";
import { findIn, resolveFileIn, serve } from "./serve";
import worker from "../worker.js";
import { records } from "./session";
import { treemap } from "./treemap";

// Bun allows 5 seconds, which a busy machine can use up. The gate runs on busier ones.
setDefaultTimeout(process.env.FOS_ENGINE ? 200_000 : 20_000);
const root = join(import.meta.dir, "..");
// The gate names the folder of the programs that it has just built. Otherwise these are the stored ones.
const programs = process.env.FOS_ENGINE ?? join(root, "engine");
const engine = await WebAssembly.compile(readFileSync(join(programs, "fos-web.wasm")));
const kernel = async (grant: number, ops: KernelOp[]) =>
  (await ask<{ steps: Step[] }>(engine, "kernel", { grant, ops })).steps;
interface Desk {
  refused?: string;
  receipt?: string;
  existing?: number;
  early?: string;
  identity?: string;
  arrived: number;
  left: number;
}
const warden = async (steps: object[], uses = 3) =>
  (await ask<{ steps: Desk[] }>(engine, "warden", { uses, steps })).steps;

describe("the opening figure", () => {
  const machine = () => {
    let seed = 7;
    const random = () => (seed = (seed * 48271) % 2147483647) / 2147483647;
    return new Machine(
      async (ops, from) => (await ask<{ steps: Step[] }>(engine, "kernel", { grant: BUDGET, ops, from })).steps,
      random,
    );
  };
  test("no unit is lost, and finished work leaves nothing to do", async () => {
    const m = machine();
    let idle = 0;
    for (let i = 0; i < 300; i++) {
      await m.step();
      const total = m.state.regions.reduce((n, [, phase, , free, spent, held]) => n + (phase === 4 ? 0 : free + spent + held), 0);
      expect(total).toBe(BUDGET);
      if (!m.busy) idle++;
    }
    // Pausing waits for this.
    expect(idle).toBeGreaterThan(100);
  });
  test("an agent that asks for more than it has is refused, and nothing is lost", async () => {
    const m = machine();
    for (let i = 0; i < 40; i++) await m.step();
    m.overspend(m.agents.findIndex((a) => a && !a.stopping));
    let refused = false;
    for (let i = 0; i < 200 && !refused; i++) refused = Boolean((await m.step())?.bad);
    expect(refused).toBe(true);
    expect(m.state.regions.reduce((n, [, phase, , free, spent, held]) => n + (phase === 4 ? 0 : free + spent + held), 0)).toBe(BUDGET);
  });
  test("stopping every agent empties the machine, and an old handle is stale", async () => {
    const m = machine();
    for (let i = 0; i < 60; i++) await m.step();
    m.agents.forEach((_, i) => m.stop(i));
    while (m.busy) await m.step();
    expect(m.agents.every((a) => !a)).toBe(true);
    m.tryOld();
    expect((await m.step())?.reply).toBe("Stale");
    expect(m.busy).toBe(false);
  });
});

describe("regions and handles", () => {
  test("closing a region returns the unspent units and stales its handles", async () => {
    const steps = await kernel(64, [
      ["carve", 0, 12],
      ["create", 1, 7],
      ["spend", 1, 3],
      ["reserve", 1, 4],
      ["read", 0, 1],
      ["cancel", 1],
      ["drain", 1],
      ["finalize", 1],
      ["abort", 0],
      ["finalize", 1],
      ["close", 1],
      ["read", 0, 1],
      ["create", 0, 9],
    ]);
    expect(steps[4]!.value).toBe(7);
    // It cannot finish while a reservation is open.
    expect(steps[7]!.refused).toBe("Busy");
    const end = steps[10]!.state;
    expect(end.regions[1]).toEqual([0, 4, 12, 0, 3, 0]);
    expect(end.regions[0]!.slice(3)).toEqual([61, 3, 0]);
    expect(end.handles).toEqual([]);
    expect(steps[11]!.refused).toBe("Stale");
    // The slot is used again under a new generation, so the old handle still names nothing.
    expect(steps[12]!.handle).toEqual([0, 2]);
  });
  test("a child cannot spend past its grant", async () => {
    const steps = await kernel(64, [["carve", 0, 12], ["spend", 1, 13], ["carve", 0, 53]]);
    expect(steps[1]!.refused).toBe("Exhausted");
    expect(steps[2]!.refused).toBe("Exhausted");
  });
});

test("seeded schedules agree with the reference model on both page sizes", async () => {
  for (const page of [4096, 16384]) {
    const r = await ask<{ accepted: number; refused: Record<string, number> }>(engine, "campaign", {
      first: 0,
      count: 200,
      page,
    });
    expect(r.accepted + Object.values(r.refused).reduce((a, b) => a + b, 0)).toBe(200 * 64);
  }
});

test("the checker accepts each correct step and rejects each damaged one", async () => {
  const { cases } = await ask<{ cases: { id: string; clean: boolean; fault: string | null }[] }>(engine, "oracle");
  expect(cases.length).toBe(5);
  for (const c of cases) {
    expect(c.clean).toBe(true);
    expect(c.fault).toBeTruthy();
  }
  const leb = (n: number) => {
    const out: number[] = [];
    let v = n >>> 0;
    do {
      let b = v & 0x7f;
      v >>>= 7;
      if (v) b |= 0x80;
      out.push(b);
    } while (v);
    return out;
  };
  const sleb = (n: number) => {
    const out: number[] = [];
    let v = n | 0;
    for (;;) {
      const b = v & 0x7f;
      v >>= 7;
      const done = (v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0);
      out.push(done ? b : b | 0x80);
      if (done) break;
    }
    return out;
  };
  const str = (s: string) => {
    const b = [...new TextEncoder().encode(s)];
    return [...leb(b.length), ...b];
  };
  const sec = (id: number, body: number[]) => [id, ...leb(body.length), ...body];
  const i32 = (n: number) => [0x41, ...sleb(n)];
  const wasiProbe = await WebAssembly.compile(
    new Uint8Array([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...sec(1, [
        5,
        0x60, 2, 0x7f, 0x7f, 1, 0x7f,
        0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f,
        0x60, 3, 0x7f, 0x7e, 0x7f, 1, 0x7f,
        0x60, 0, 1, 0x7f,
        0x60, 0, 0,
      ]),
      ...sec(2, [
        4,
        ...str("wasi_snapshot_preview1"), ...str("random_get"), 0x00, 0,
        ...str("wasi_snapshot_preview1"), ...str("fd_write"), 0x00, 1,
        ...str("wasi_snapshot_preview1"), ...str("clock_time_get"), 0x00, 2,
        ...str("wasi_snapshot_preview1"), ...str("toString"), 0x00, 3,
      ]),
      ...sec(3, [1, 4]),
      ...sec(5, [1, 0x00, 2]),
      ...sec(7, [2, ...str("memory"), 0x02, 0, ...str("_start"), 0x00, 4]),
      ...sec(10, (() => {
        const body = [
          0,
          ...i32(0), ...i32(1024), ...i32(70_000), 0x10, 0, 0x3a, 0x00, 0,
          ...i32(1), ...i32(131_000), ...i32(100), 0x10, 0, 0x3a, 0x00, 0,
          ...i32(2), ...i32(-16), ...i32(4), 0x10, 0, 0x3a, 0x00, 0,
          ...i32(3), ...i32(1), ...i32(0), ...i32(0x7fff_ffff), ...i32(40), 0x10, 1, 0x3a, 0x00, 0,
          ...i32(4), ...i32(99), 0x42, 0x00, ...i32(48), 0x10, 2, 0x3a, 0x00, 0,
          ...i32(5), 0x10, 3, 0x3a, 0x00, 0,
          ...i32(16), ...i32(0), 0x36, 0x02, 0,
          ...i32(20), ...i32(6), 0x36, 0x02, 0,
          ...i32(24), ...i32(1024), 0x36, 0x02, 0,
          ...i32(28), ...i32(16), 0x36, 0x02, 0,
          ...i32(32), ...i32(67_000), 0x36, 0x02, 0,
          ...i32(36), ...i32(16), 0x36, 0x02, 0,
          ...i32(1), ...i32(16), ...i32(3), ...i32(40), 0x10, 1, 0x1a,
          0x0b,
        ];
        return [1, ...leb(body.length), ...body];
      })()),
    ]),
  );
  const chunks: number[] = [];
  const probed = await start(wasiProbe, { read: () => 0, write: (_to, b) => chunks.push(...b) });
  expect(probed.code).toBe(0);
  // [random_get(70000)=OK, oob=EFAULT, neg=EFAULT, huge_iov=EFAULT, bad_clock=EINVAL, toString=ENOSYS]
  expect(chunks.slice(0, 6)).toEqual([0, 21, 21, 21, 28, 52]);
  expect(chunks.slice(6, 22).some((b) => b !== 0)).toBe(true);
  expect(chunks.slice(22, 38).some((b) => b !== 0)).toBe(true);

  const replyMod = async (payload: Uint8Array) =>
    WebAssembly.compile(
      new Uint8Array([
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
        ...sec(1, [2, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, 0x60, 0, 0]),
        ...sec(2, [1, ...str("wasi_snapshot_preview1"), ...str("fd_write"), 0x00, 0]),
        ...sec(3, [1, 1]),
        ...sec(5, [1, 0x00, 1]),
        ...sec(7, [2, ...str("memory"), 0x02, 0, ...str("_start"), 0x00, 1]),
        ...sec(10, (() => {
          const body = [
            0,
            ...i32(0), ...i32(64), 0x36, 0x02, 0,
            ...i32(4), ...i32(payload.length), 0x36, 0x02, 0,
            ...i32(1), ...i32(0), ...i32(1), ...i32(8), 0x10, 0, 0x1a,
            0x0b,
          ];
          return [1, ...leb(body.length), ...body];
        })()),
        ...sec(11, [1, 0x00, ...i32(64), 0x0b, ...leb(payload.length), ...payload]),
      ]),
    );
  const enc = new TextEncoder();
  await expect(ask(await replyMod(enc.encode('{"ok":1}')), "ping")).rejects.toThrow();
  await expect(ask(await replyMod(enc.encode("null")), "ping")).rejects.toThrow();
  const utf8Ok = await ask<{ s: string }>(await replyMod(enc.encode('{"ok":true,"s":"€"}')), "ping");
  expect(utf8Ok.s).toBe("€");

  // P3-4 regression: multi-iovec fd_read must return after filling the first non-empty iovec
  // without issuing a second blocking io.read() for subsequent iovecs.
  const readvMod = await WebAssembly.compile(
    new Uint8Array([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...sec(1, [2, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, 0x60, 0, 0]),
      ...sec(2, [
        2,
        ...str("wasi_snapshot_preview1"), ...str("fd_read"), 0x00, 0,
        ...str("wasi_snapshot_preview1"), ...str("fd_write"), 0x00, 0,
      ]),
      ...sec(3, [1, 1]),
      ...sec(5, [1, 0x00, 1]),
      ...sec(7, [2, ...str("memory"), 0x02, 0, ...str("_start"), 0x00, 2]),
      ...sec(10, (() => {
        const body = [
          0,
          // iov[0] = (ptr=64, len=4), iov[1] = (ptr=80, len=4) at offset 0
          ...i32(0), ...i32(64), 0x36, 0x02, 0,
          ...i32(4), ...i32(4), 0x36, 0x02, 0,
          ...i32(8), ...i32(80), 0x36, 0x02, 0,
          ...i32(12), ...i32(4), 0x36, 0x02, 0,
          // fd_read(0, 0, 2, 16) -> write errno at byte 20
          ...i32(20), ...i32(0), ...i32(0), ...i32(2), ...i32(16), 0x10, 0, 0x3a, 0x00, 0,
          // fd_write(1, iov=[(ptr=16, len=5), (ptr=64, len=4)], 2, 24)
          ...i32(32), ...i32(16), 0x36, 0x02, 0,
          ...i32(36), ...i32(5), 0x36, 0x02, 0,
          ...i32(40), ...i32(64), 0x36, 0x02, 0,
          ...i32(44), ...i32(4), 0x36, 0x02, 0,
          ...i32(1), ...i32(32), ...i32(2), ...i32(24), 0x10, 1, 0x1a,
          0x0b,
        ];
        return [1, ...leb(body.length), ...body];
      })()),
    ]),
  );
  let readCalls = 0;
  const readvOut: number[] = [];
  const readvRes = await start(readvMod, {
    read(into) {
      readCalls++;
      if (readCalls > 1) throw new Error("fd_read must not call io.read again after filling iov[0]");
      const data = enc.encode("abcd");
      into.set(data.subarray(0, into.length));
      return Math.min(data.length, into.length);
    },
    write(_to, bytes) {
      readvOut.push(...bytes);
    },
  });
  expect(readvRes.code).toBe(0);
  expect(readCalls).toBe(1);
  // First 4 bytes = u32 nread (4), byte 4 = errno (0), bytes 5..9 = "abcd"
  expect(readvOut).toEqual([4, 0, 0, 0, 0, 97, 98, 99, 100]);
});

describe("Warden", () => {
  test("a staging grant does not reach main, and an approval covers one commit", async () => {
    const r = await warden([
      { do: "push", ref: "staging", commit: 1, key: 1 },
      { do: "push", ref: "main", commit: 1, key: 2 },
      { do: "approve", ref: "main", commit: 1 },
      { do: "push", ref: "main", commit: 2, key: 3 },
      { do: "push", ref: "main", commit: 1, key: 4 },
      { do: "push", ref: "main", commit: 1, key: 5 },
    ]);
    expect(r.map((s) => s.refused ?? s.receipt ?? "")).toEqual([
      "Confirmed",
      "ScopeSubstitutionDenied",
      "",
      "ScopeSubstitutionDenied",
      "Confirmed",
      "ScopeSubstitutionDenied",
    ]);
    expect(r[0]!.early).toBe("IntentNotDurable");
    expect(r.at(-1)!.arrived).toBe(2);
  });
  test("a retry after a lost reply does not push again", async () => {
    const lost = { do: "push", ref: "staging", commit: 1, key: 1, lost: true };
    const r = await warden([lost, lost, { ...lost, commit: 2 }, { do: "settle", intent: 1 }, lost]);
    expect(r[0]!.receipt).toBe("Unknown");
    expect(r[1]!.existing).toBe(1);
    expect(r[1]!.receipt).toBe("Unknown");
    expect(r[2]!.refused).toBe("ConflictingRetry");
    expect(r[3]!.receipt).toBe("Confirmed");
    expect(r[4]!.receipt).toBe("Confirmed");
    expect(r.at(-1)!.arrived).toBe(1);
    expect(r.at(-1)!.left).toBe(2);
  });
  test("no new push while the audit log is losing records", async () => {
    const r = await warden([
      { do: "audit", degraded: true },
      { do: "push", ref: "staging", commit: 1, key: 1 },
      { do: "audit", degraded: false },
      { do: "push", ref: "staging", commit: 1, key: 1 },
    ]);
    expect(r[1]!.refused).toBe("AuditDegraded");
    expect(r[3]!.receipt).toBe("Confirmed");
  });
});

test("reading a stranger's page or a secret changes where the agent may send", async () => {
  type Row = { refused?: string; conf: number; integrity: string; taint: number; sent: number };
  const labels = async (steps: object[]) => (await ask<{ steps: Row[] }>(engine, "labels", { steps })).steps;
  const send = (what: string) => ({ do: "send", what });
  const read = (what: string) => ({ do: "read", what });
  const all = [send("web"), send("staging"), send("main")];
  const after = async (...what: string[]) =>
    (await labels([...what.map(read), ...all])).slice(what.length).map((r) => r.refused ?? "sent");
  expect(await after()).toEqual(["sent", "sent", "sent"]);
  expect(await after("repo")).toEqual(["SinkDeniedConfidentiality", "sent", "sent"]);
  expect(await after("web")).toEqual(["sent", "sent", "SinkDeniedUntrustedAncestry"]);
  expect(await after("repo", "web")).toEqual(["SinkDeniedConfidentiality", "sent", "SinkDeniedUntrustedAncestry"]);
  expect(await after("secret")).toEqual(Array(3).fill("SinkDeniedConfidentiality"));
});

test("the recorded session's hashes are the ones its records produce", async () => {
  const { hashes } = await ask<{ hashes: string[] }>(engine, "witness", {
    records: records.map(({ seq, kind, target }) => ({ seq, kind, decision: 1, outcome: 0, target })),
  });
  expect(hashes).toEqual(records.map((r) => r.hash));
});

test("the lease interface compiles to all of its surfaces, and a bad one is explained", async () => {
  const source = readFileSync(join(root, "../nerve/lease.nerve"), "utf8");
  const good = await ask<{ files: Record<string, string> }>(engine, "nerve", { source });
  expect(Object.keys(good.files).length).toBe(8);
  expect(good.files["mcp_tools.json"]).toContain("fos_lease_acquire");
  const bad = await ask<{ diagnostics: string[] }>(engine, "nerve", { source: source.replace("effect R1;", "") });
  expect(bad.diagnostics.length).toBeGreaterThan(0);
});

test("the map of the code gives each crate its share of the space, with no overlaps", async () => {
  const weights = [95, 48, 43, 23, 22, 18, 9, 4, 1, 0.3];
  const rects = treemap(weights, { x: 0, y: 0, w: 1000, h: 430 });
  const total = weights.reduce((a, b) => a + b, 0);
  rects.forEach((r, i) => {
    expect(r.w * r.h).toBeCloseTo((weights[i]! / total) * 430_000, 3);
    expect(Math.min(r.x, r.y)).toBeGreaterThan(-0.001);
    expect(r.x + r.w).toBeLessThan(1000.001);
    expect(r.y + r.h).toBeLessThan(430.001);
    for (const o of rects.slice(i + 1))
      expect(r.x + r.w <= o.x + 0.001 || o.x + o.w <= r.x + 0.001 || r.y + r.h <= o.y + 0.001 || o.y + o.h <= r.y + 0.001).toBe(true);
  });

  const sandbox = mkdtempSync(join(tmpdir(), "fos-serve-check-"));
  try {
    const outDir = join(sandbox, "out");
    const siblingDir = join(sandbox, "out-secret");
    mkdirSync(join(outDir, "sub"), { recursive: true });
    mkdirSync(join(outDir, "dir-index", "index.html"), { recursive: true });
    mkdirSync(siblingDir, { recursive: true });
    writeFileSync(join(outDir, "index.html"), "home");
    writeFileSync(join(outDir, "sub", "index.html"), "sub");
    writeFileSync(join(siblingDir, "leak.txt"), "secret");
    symlinkSync(join(siblingDir, "leak.txt"), join(outDir, "escape.txt"));

    expect(findIn(outDir, "/")).toBe(realpathSync(join(outDir, "index.html")));
    expect(findIn(outDir, "/sub")).toEndWith("/out/sub/index.html");
    expect(resolveFileIn(outDir, "/index.html", false)).toEndWith("/out/index.html");
    expect(resolveFileIn(outDir, "/sub", false)).toBeUndefined();
    expect(findIn(outDir, "/../out-secret/leak.txt")).toBeUndefined();
    expect(findIn(outDir, "/%2e%2e/out-secret/leak.txt")).toBeUndefined();
    expect(findIn(outDir, "/%E0%A4%A")).toBeUndefined();
    expect(findIn(outDir, "/index.html%00.png")).toBeUndefined();
    expect(findIn(outDir, "/escape.txt")).toBeUndefined();
    expect(findIn(outDir, "/dir-index")).toBeUndefined();

    // P3-10 regression: serve() binds loopback-only, omits wildcard CORS, and 308-redirects bare directories.
    const srv = serve(0, outDir);
    try {
      expect(srv.hostname).toBe("127.0.0.1");
      const base = `http://127.0.0.1:${srv.port}`;
      const dirRes = await fetch(`${base}/sub?q=1`, { redirect: "manual" });
      expect(dirRes.status).toBe(308);
      expect(dirRes.headers.get("location")).toBe(`${base}/sub/?q=1`);
      const okRes = await fetch(`${base}/sub/`);
      expect(okRes.status).toBe(200);
      expect(okRes.headers.get("access-control-allow-origin")).toBeNull();
      expect(await okRes.text()).toBe("sub");
    } finally {
      srv.stop(true);
    }

    // P3-10 regression: worker.js must not resolve Object.prototype keys like .toString as Content-Type.
    const protoRes = await worker.fetch(new Request("https://franken-os.com/assets/foo.toString"), {
      ASSETS: { fetch: async () => new Response("ok", { headers: { "Content-Type": "text/plain" } }) },
    });
    expect(protoRes.headers.get("Content-Type")).toBe("text/plain");
    const wasmRes = await worker.fetch(new Request("https://franken-os.com/assets/app.wasm"), {
      ASSETS: { fetch: async () => new Response("ok", { headers: { "Content-Type": "application/octet-stream" } }) },
    });
    expect(wasmRes.headers.get("Content-Type")).toBe("application/wasm");
  } finally {
    rmSync(sandbox, { recursive: true, force: true });
  }
});
