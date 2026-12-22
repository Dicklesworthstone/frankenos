/**
 * The engine the figures run: FrankenOS crates compiled to WebAssembly (web/engine).
 * It is a WASI command that reads one JSON request and writes one JSON reply. The page fetches and
 * compiles it once, when the first figure needs it.
 */
import { run } from "./wasi";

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

let module: Promise<WebAssembly.Module> | undefined;
const url = () => document.querySelector<HTMLMetaElement>('meta[name="fos-engine"]')!.content;

/** Fetches and compiles the engine once. A failed fetch can be tried again. */
export function load() {
  module ??= (async () => {
    try {
      return await WebAssembly.compileStreaming(fetch(url()));
    } catch {
      // A server that sends the wrong type: compile from the bytes instead.
      return WebAssembly.compile(await (await fetch(url())).arrayBuffer());
    }
  })();
  module.catch(() => (module = undefined));
  return module;
}

export async function ask<T>(module: WebAssembly.Module, op: string, request: Record<string, unknown> = {}) {
  const r = await run(module, JSON.stringify({ op, ...request }));
  const text = new TextDecoder().decode(r.stdout);
  if (!text) throw Error(r.stderr || `The engine exited ${r.code}`);
  const reply = JSON.parse(text) as T & { ok: boolean; error?: string };
  if (!reply.ok) throw Error(reply.error);
  return { ...reply, ms: r.ms };
}
export const call = async <T>(op: string, request: Record<string, unknown> = {}) =>
  ask<T>(await load(), op, request);

export const kernel = (grant: number, ops: KernelOp[], from = 0) =>
  call<{ steps: Step[] }>("kernel", { grant, ops, from }).then((r) => r.steps);
