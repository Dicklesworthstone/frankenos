/** A tree of regions. Stopping one closes everything under it, children first, one kernel operation at a time. */
import { kernel, type KernelOp, type State } from "../client/engine";
import { $, $$, embedded, sleep } from "./lib";

interface Node {
  name: string;
  parent: number;
  grant: number;
  spent: number;
  held: number;
}
const NAMES = ["open", "closing", "draining", "finalizing", "closed"];

export default async function regions(root: HTMLElement) {
  const tree = embedded<Node[]>(root, "tree");
  const leaves = $$<HTMLButtonElement>(root, "[data-node]");
  const lines = $$<SVGElement>(root, ".grove path");
  const phases = $$(root, "[data-phase]");
  const say = $(root, "[data-say]");
  const reset = $<HTMLButtonElement>(root, '[data-do="reset"]');
  const budget = tree[0]!.grant;
  // Region numbers follow the order they are carved in, so a node's place in the list is its region.
  const start: KernelOp[] = tree.slice(1).flatMap((n, i): KernelOp[] => [
    ["carve", n.parent, n.grant],
    ...(n.spent ? [["spend", i + 1, n.spent] as KernelOp] : []),
  ]);
  for (const [i, n] of tree.entries()) if (n.held) start.push(["reserve", i, n.held]);
  let ops = start;
  let state: State;
  let busy = true;

  const paint = (target?: number) => {
    leaves.forEach((leaf, i) => {
      const [, phase, , free, , held] = state.regions[i]!;
      leaf.dataset.state = NAMES[phase]!;
      leaf.disabled = i === 0 || phase === 4 || busy;
      $(leaf, "[data-free]").textContent = phase === 4 ? "closed" : String(free + held);
      leaf.style.setProperty("--full", String((free + held) / tree[i]!.grant));
      if (i) leaf.setAttribute("aria-label", phase === 4 ? `${tree[i]!.name}, closed` : `Stop ${tree[i]!.name}, ${free + held} units left`);
      if (i) lines[i - 1]!.dataset.state = NAMES[phase]!;
    });
    const at = target === undefined ? 0 : state.regions[target]![1];
    phases.forEach((p, i) => {
      p.toggleAttribute("data-at", i === at);
      p.toggleAttribute("data-past", i < at);
    });
  };
  const run = async (next: KernelOp[], from: number) => {
    const steps = await kernel(budget, next, from);
    const refused = steps.find((s) => s.refused);
    if (refused) throw Error(`The kernel refused a step of the walkthrough: ${refused.refused}`);
    state = steps.at(-1)!.state;
    ops = next;
  };
  const settle = async (region: number, target: number, seen: { units: number; count: number }) => {
    for (const [child, r] of state.regions.entries()) if (r[0] === region && r[1] !== 4) await settle(child, target, seen);
    const step = async (op: KernelOp, ms: number) => {
      await run([...ops, op], ops.length);
      paint(target);
      await sleep(ms);
    };
    await step(["drain", region], 210);
    for (const [ticket, [owner, amount, decision]] of state.tickets.entries())
      if (owner === region && decision === 0) {
        say.textContent = `${tree[region]!.name} had ${amount} units reserved. They go back.`;
        await step(["abort", ticket], 420);
      }
    await step(["finalize", region], 210);
    await step(["close", region], 260);
    seen.count++;
  };
  leaves.forEach((leaf, i) =>
    leaf.addEventListener("click", async () => {
      if (busy || !i) return;
      busy = true;
      const { parent, name } = tree[i]!;
      const before = state.regions[parent]![3];
      const seen = { units: 0, count: 0 };
      try {
        say.textContent = `Stopping ${name}.`;
        await run([...ops, ["cancel", i]], ops.length);
        paint(i);
        await sleep(420);
        await settle(i, i, seen);
        const back = state.regions[parent]![3] - before;
        const inside = seen.count - 1;
        say.textContent = `${name} is closed${inside ? `, with the ${inside === 1 ? "one region" : `${inside} regions`} inside it` : ""}. ${back} units went back to ${tree[parent]!.name}.`;
      } finally {
        busy = false;
        paint(i);
      }
    }),
  );
  const plant = async () => {
    busy = true;
    try {
      await run(start, start.length - 1);
    } finally {
      busy = false;
    }
    paint();
  };
  reset.addEventListener("click", async () => {
    if (busy) return;
    await plant();
    say.textContent = "Pick anything in the tree to stop it.";
  });
  await plant();
}
