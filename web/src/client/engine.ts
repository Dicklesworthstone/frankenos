/**
 * The engine the figures run: FrankenOS crates compiled to WebAssembly (web/engine).
 * It is a WASI command that reads one JSON request and writes one JSON reply. The page fetches and
 * compiles it once, when the first figure needs it.
 */
import { start, supply } from "./wasi";

/** [parent or -1, phase 0..4, grant, free, spent, held] */
export type Region = [parent: number, phase: number, grant: number, free: number, spent: number, held: number];
export interface State {
  regions: Region[];
  /** [region, amount, 0 held | 1 committed | 2 aborted] */
  tickets: [number, number, number][];
  /** [slot, generation, region, object, rights] */
  handles: [number, number, number, number, number][];
  /** [region, value, revoked] */
  objects: [number, number, boolean][];
}
export interface Step {
  state: State;
  refused?: string;
  region?: number;
  ticket?: number;
  handle?: [slot: number, generation: number];
  value?: number;
}
export type KernelOp = [verb: string, ...operands: number[]];

/** Fetches a file of this version of the site. If it's gone, home.ts hears of it and looks for a newer version. */
export async function get(url: string) {
  const r = await fetch(url);
  if (r.status === 404) dispatchEvent(new Event("gone"));
  if (!r.ok) throw Error(`${url} answered ${r.status}`);
  return r;
}

let module: Promise<WebAssembly.Module> | undefined;
const url = () => document.querySelector<HTMLMetaElement>('meta[name="fos-engine"]')!.content;

/** Fetches and compiles the engine once. A failed fetch can be tried again. */
export function load() {
  module ??= (async () => {
    try {
      return await WebAssembly.compileStreaming(fetch(url()));
    } catch {
      // A server that sends the wrong type: compile from the bytes instead.
      return WebAssembly.compile(await (await get(url())).arrayBuffer());
    }
  })();
  module.catch(() => (module = undefined));
  return module;
}

export async function ask<T>(module: WebAssembly.Module, op: string, request: Record<string, unknown> = {}) {
  const said = { out: "", err: "" };
  const heard = { out: new TextDecoder(), err: new TextDecoder() };
  const { code, ms } = await start(module, {
    read: supply(new TextEncoder().encode(JSON.stringify({ op, ...request }))),
    write: (to, bytes) => void (said[to] += heard[to].decode(bytes, { stream: true })),
  });
  said.out += heard.out.decode();
  said.err += heard.err.decode();
  if (!said.out) throw Error(said.err || `The engine exited ${code}`);
  const parsed: unknown = JSON.parse(said.out);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw Error("The engine returned a malformed reply");
  }
  const reply = parsed as T & { ok: unknown; error?: unknown };
  if (reply.ok !== true) {
    throw Error(typeof reply.error === "string" && reply.error ? reply.error : "The engine refused the request");
  }
  return { ...(reply as T & { ok: boolean; error?: string }), ms };
}
export const call = async <T>(op: string, request: Record<string, unknown> = {}) =>
  ask<T>(await load(), op, request);

export const kernel = (grant: number, ops: KernelOp[], from = 0) =>
  call<{ steps: Step[] }>("kernel", { grant, ops, from }).then((r) => r.steps);
