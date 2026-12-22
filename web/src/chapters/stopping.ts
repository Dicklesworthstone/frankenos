/** 05. Regions: a tree of work that ends together, and one helper stopped at any point. */
import { icon, type Icon } from "../icons";
import { escape } from "../layout";
import { button, embed, figure, notes, type Chapter } from "../parts";
import { ref } from "../plan";

/** The tree the figure grows. Each node is a region the kernel carves out of its parent's budget. */
export interface Node {
  id: string;
  name: string;
  glyph: Icon;
  parent: number;
  grant: number;
  /** Units it has already used, and units it has reserved and not yet settled. */
  spent: number;
  held: number;
  /** Where it stands in the drawing, in percent: across, down. */
  at: [x: number, y: number];
}
export const tree: Node[] = [
  { id: "machine", name: "machine", glyph: "chip", parent: -1, grant: 256, spent: 0, held: 0, at: [50, 9] },
  { id: "swarm", name: "swarm", glyph: "people", parent: 0, grant: 150, spent: 6, held: 0, at: [33, 34] },
  { id: "shell", name: "your shell", glyph: "terminal", parent: 0, grant: 24, spent: 3, held: 0, at: [84, 34] },
  { id: "fix", name: "fix-tests", glyph: "agent", parent: 1, grant: 70, spent: 9, held: 6, at: [17, 61] },
  { id: "docs", name: "docs", glyph: "agent", parent: 1, grant: 40, spent: 12, held: 0, at: [50, 61] },
  { id: "build", name: "build", glyph: "layers", parent: 3, grant: 24, spent: 7, held: 5, at: [8.5, 89] },
  { id: "server", name: "dev server", glyph: "network", parent: 3, grant: 12, spent: 2, held: 0, at: [27.5, 89] },
  { id: "install", name: "npm install", glyph: "terminal", parent: 4, grant: 10, spent: 4, held: 3, at: [50, 89] },
];
const PHASES: [name: string, text: string][] = [
  ["Open", "Work can start here"],
  ["Closing", "Nothing new is let in"],
  ["Draining", "What was under way finishes or is ended"],
  ["Finalizing", "Reservations are settled, budget goes back"],
  ["Closed", "Nothing is left"],
];
const line = (n: Node) => {
  const p = tree[n.parent]!;
  const middle = (p.at[1] + n.at[1]) / 2;
  return `<path data-to="${n.id}" vector-effect="non-scaling-stroke" d="M${p.at[0]} ${p.at[1]}C${p.at[0]} ${middle} ${n.at[0]} ${middle} ${n.at[0]} ${n.at[1]}"/>`;
};
const treeFig = `<div class="regions"><div class="grove"><svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">${tree.slice(1).map(line).join("")}</svg>${tree
  .map(
    (n, i) =>
      `<button type="button" class="leaf" data-node="${i}" style="left:${n.at[0]}%;top:${n.at[1]}%"${n.name.includes(" ") ? " data-two" : ""}${i ? "" : " disabled"}>${icon(n.glyph)}<b>${escape(n.name)}</b><span data-free>${n.grant}</span><i class="fill" aria-hidden="true"></i></button>`,
  )
  .join("")}</div><div class="regions-side"><ol class="phases">${PHASES.map(([name, text], i) => `<li data-phase="${i}"><b>${name}</b><span>${escape(text)}</span></li>`).join("")}</ol><div class="regions-foot">${button("Start over", 'data-do="reset"', "redo")}<p data-say aria-live="polite">Pick anything in the tree to stop it.</p></div></div></div>${embed("tree", tree.map(({ name, parent, grant, spent, held }) => ({ name, parent, grant, spent, held })))}`;

const race = `<div class="race"><label class="range" data-range="at"><span>The stop arrives</span><output></output><input type="range" min="0" max="8" step="1" value="5"></label><ol class="track" data-track></ol><div class="split" aria-hidden="true"><i class="s-spent" data-bar="spent"></i><i class="s-held" data-bar="held"></i><i class="s-free" data-bar="free"></i></div><dl class="ends" aria-live="polite"><div class="e-spent"><dt>Spent for good</dt><dd data-of="spent"></dd></div><div class="e-back"><dt>Back with the parent</dt><dd data-of="back"></dd></div><div><dt>Open files left</dt><dd data-of="handles"></dd></div><div><dt>Using its old handle</dt><dd data-of="stale"></dd></div></dl></div>`;

export const stopping: Chapter = {
  id: "stopping",
  nav: "Stopping",
  label: "Lifetime and budget",
  hue: "#74e0c8",
  art: "nest",
  title: "Stopping a job stops *all of it*.",
  thesis: "Processes, open files, timers and budget all belong to a region, and regions nest. The kernel reports a region closed only when nothing inside is left.",
  sections: [
    {
      id: "regions",
      eyebrow: "A tree of work",
      title: "Stop one, and *its branch* goes with it.",
      more: ["Regions in the plan", ref("7")],
      body: figure({
        name: "regions",
        todo: "Stop anything in this tree. The number is the budget it still has",
        kind: "live",
        source: "fos-nucleus-region",
        body: treeFig,
        foot: "Budget only moves down when something starts and back up when it ends, so a job that starts a hundred helpers still has what it started with.",
      }),
    },
    {
      id: "race",
      eyebrow: "One helper, up close",
      title: "Interrupt it at the *worst moment*.",
      body:
        figure({
          name: "stopping",
          todo: "A helper has 24 units. Drag the stop to any point in its work",
          kind: "live",
          source: "fos-nucleus-region",
          body: race,
          foot: "Wherever the stop lands, spent and returned add up to 24. In QEMU the kernel makes the same check at every boot, and the boot fails if a unit is missing.",
        }) +
        notes([
          ["scale", "One outcome each", "A reservation is committed or returned, once. If the stop and the commit arrive together, one of them wins and the record says which."],
          ["key", "Old handles stay dead", "A reused slot gets a new generation number, so a handle kept from before points to nothing."],
          ["coins", "Nothing is created", "Every unit is free, reserved or spent. The kernel counts them after each change."],
        ]),
    },
  ],
};
