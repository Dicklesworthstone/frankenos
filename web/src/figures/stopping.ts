/** One helper's work, with the stop placed anywhere in it. */
import { kernel, type KernelOp, type Step } from "../client/engine";
import { $, latest, range } from "./lib";

const GRANT = 24;
/** The helper's region is 1. Its file is handle slot 0, generation 1. */
const WORK: [label: string, op: KernelOp][] = [
  ["opens a file", ["create", 1, 7]],
  ["spends 3", ["spend", 1, 3]],
  ["reserves 6", ["reserve", 1, 6]],
  ["reads the file", ["read", 0, 1]],
  ["commits the 6", ["commit", 0]],
  ["spends 4", ["spend", 1, 4]],
  ["reserves 5", ["reserve", 1, 5]],
  ["commits the 5", ["commit", 1]],
];

export default function stopping(root: HTMLElement) {
  const track = $(root, "[data-track]");
  const of = (name: string) => $(root, `[data-of="${name}"]`);
  const newest = latest();

  async function run(at: number): Promise<[tried: Step[], end: Step, stale: Step, returned: number]> {
    const head: KernelOp[] = [["carve", 0, GRANT], ...WORK.slice(0, at).map(([, op]) => op), ["cancel", 1]];
    const late = WORK.slice(at).map(([, op]) => op);
    const steps = await kernel(64, [...head, ...late, ["drain", 1]]);
    const open = steps.at(-1)!.state.tickets.flatMap(([, , d], i) => (d === 0 ? [i] : []));
    const all: KernelOp[] = [...head, ...late, ["drain", 1], ...open.map((i): KernelOp => ["abort", i]), ["finalize", 1], ["close", 1], ["read", 0, 1]];
    const done = await kernel(64, all);
    const held = steps.at(-1)!.state.regions[1]![5];
    return [done.slice(1, head.length - 1).concat(done.slice(head.length, head.length + late.length)), done.at(-2)!, done.at(-1)!, held];
  }
  const show = (at: number) =>
    newest(run(at), ([tried, end, stale, returned]) => {
      const cells = WORK.map(([label], i) => {
        const refused = i >= at;
        // A reservation the stop caught open: made before it, and never committed.
        const caught = !refused && ((i === 2 && at <= 4) || (i === 6 && at === 7));
        const note = refused ? "refused" : caught ? "returned" : "done";
        if (refused !== (tried[i]!.refused !== undefined)) throw Error("The engine disagrees about step " + i);
        return `<li class="${note}"><b>${label}</b><span>${note}</span></li>`;
      });
      cells.splice(at, 0, '<li class="cut"><b>stop</b></li>');
      track.innerHTML = cells.join("");
      const spent = end.state.regions[1]![4];
      for (const [name, v] of Object.entries({ spent, held: returned, free: GRANT - spent - returned })) $(root, `[data-bar="${name}"]`).style.flexGrow = String(v);
      of("spent").textContent = `${spent} units`;
      of("back").textContent = returned ? `${GRANT - spent} units, ${returned} of them reserved` : `${GRANT - spent} units`;
      of("handles").textContent = end.state.handles.length ? String(end.state.handles.length) : "none";
      of("stale").textContent = stale.refused === "Stale" ? "refused as stale" : "allowed";
    });
  const first = range(root, "at", (v) => (v === 0 ? "before it starts" : v === WORK.length ? "after its last step" : `after step ${v} of ${WORK.length}`), show);
  return show(first);
}
