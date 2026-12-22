/** 09. The comparison with a second implementation, planted bugs, and a map of the code. */
import { allCrates, campaignOps, crates, unsafeSites } from "../facts";
import { escape } from "../layout";
import { button, embed, figure, notes, type Chapter } from "../parts";
import { ref } from "../plan";
import { treemap } from "../treemap";

const n = (v: number) => v.toLocaleString("en-US");
const defects: [id: string, plant: string][] = [
  ["refund", "Return one unit too many when a region closes"],
  ["orphan", "Close a region but leave one of its handles behind"],
  ["permit", "Report a reservation settled but leave it open"],
  ["rights", "Hand out a read-only copy that can also write"],
  ["mutate", "Refuse a request but charge for it anyway"],
];
const versus = `<div class="versus"><div class="twin t-kernel"><b>Kernel code</b><span>fos-nucleus-region</span></div><div class="lockstep" data-lockstep aria-hidden="true">${"<i></i>".repeat(16)}</div><div class="twin t-model"><b>Reference model</b><span>fos-reference</span></div></div>`;
const campaign = `${versus}<div class="proof"><div class="proof-run"><p class="big" data-of="ops">0</p><p class="proof-sub">operations compared, <b data-of="bad">0</b> disagreements</p><div class="meter"><i></i></div><p class="proof-sub" data-of="refused">Both get the same operation. Their replies and their complete state must be identical.</p>${button("Run 64,000 operations", 'data-do="run"', "play", "go")}</div><div class="proof-bugs"><p class="micro">Would it notice a bug? Plant one and see</p><ul>${defects
  .map(([id, plant]) => `<li data-bug="${id}"><i aria-hidden="true"></i><span>${escape(plant)}</span><em>not run</em></li>`)
  .join("")}</ul>${button("Plant all five", 'data-do="plant"', "bug")}</div></div>`;

/* ---------- The map ---------- */
const GROUPS: [group: keyof typeof crates, name: string][] = [
  ["nucleus", "Kernel"],
  ["frame", "Hardware layer"],
  ["services", "Services"],
  ["tools", "Tools"],
  ["lab", "Test lab"],
  ["drivers", "Drivers"],
];
const lines = (g: keyof typeof crates) => crates[g].reduce((a, c) => a + c.lines, 0);
const order = GROUPS.map(([g]) => g).sort((a, b) => lines(b) - lines(a));
/** Placed twice, once for a wide screen and once for a tall one. Percentages, as custom properties. */
const place = (w: number, h: number) => {
  const boxes = treemap(order.map(lines), { x: 0, y: 0, w, h });
  return new Map(
    order.flatMap((g, i) => {
      const inner = treemap(crates[g].map((c) => c.lines), boxes[i]!);
      return crates[g].map((c, j) => [c.name, inner[j]!] as const);
    }),
  );
};
const [WIDE, TALL] = [{ w: 1000, h: 430 }, { w: 360, h: 620 }];
const [wide, tall] = [place(WIDE.w, WIDE.h), place(TALL.w, TALL.h)];
const pct = (v: number, of: number) => `${((v / of) * 100).toFixed(2)}%`;
const at = (name: string) => {
  const [a, b] = [wide.get(name)!, tall.get(name)!];
  return `--x:${pct(a.x, WIDE.w)};--y:${pct(a.y, WIDE.h)};--w:${pct(a.w, WIDE.w)};--h:${pct(a.h, WIDE.h)};--tx:${pct(b.x, TALL.w)};--ty:${pct(b.y, TALL.h)};--tw:${pct(b.w, TALL.w)};--th:${pct(b.h, TALL.h)}`;
};
const sites = order.flatMap((g) => crates[g].flatMap((c) => c.unsafe.map((s) => [`${c.name}/${s.at}`, s.why])));
let dot = 0;
const map = `<div class="codemap"><div class="tiles" role="img" aria-label="${allCrates.length} crates drawn by size. All ${unsafeSites} unsafe sites are in ${allCrates.filter((c) => c.unsafe.length).length} of them, in the hardware layer.">${order
  .map((g) =>
    crates[g]
      .map((c) => {
        const area = wide.get(c.name)!;
        const small = area.w < 74 || area.h < 40;
        return `<div class="tile g-${g}${small ? " tiny" : ""}" style="${at(c.name)}" title="${c.name}, ${n(c.lines)} lines"><div><b>${c.name.replace(/^fos-/, "")}</b><span>${n(c.lines)}</span>${c.unsafe.length ? `<p class="dots">${c.unsafe.map(() => `<i data-site="${dot++}"></i>`).join("")}</p>` : ""}</div></div>`;
      })
      .join(""),
  )
  .join("")}</div><ul class="map-key">${GROUPS.map(([g, name]) => `<li class="g-${g}"><i></i>${name} <b>${n(lines(g))}</b></li>`).join("")}<li class="k-unsafe"><i></i>unsafe site <b>${unsafeSites}</b></li></ul><div class="map-foot">${button("Show me one", 'data-do="one"', "dice")}<p data-say aria-live="polite">Each red dot is one place where Rust’s memory checks are off, with a written reason why it is sound.</p></div></div>${embed("sites", sites)}`;

export const proof: Chapter = {
  id: "proof",
  nav: "Proof",
  label: "Verification",
  hue: "#c8ea6a",
  art: "twins",
  title: "The checker has to catch *planted bugs*.",
  thesis: "The kernel’s resource code is tested against a second implementation written separately from the specification. A checker counts only once it has caught a bug put there on purpose.",
  sections: [
    {
      id: "campaign",
      eyebrow: "Two implementations",
      title: "Compared after *every step*.",
      more: ["How the lab works", ref("29")],
      body:
        figure({
          name: "proof",
          todo: `The repository’s check does ${n(campaignOps)} operations at each of two page sizes. This is a shorter run`,
          kind: "live",
          source: "fos-refine",
          body: campaign,
        }) +
        notes([
          ["redo", "Failures replay", "The simulator runs from a seed. The same seed gives the same schedule, so a rare bug can be run again."],
          ["clock", "“Did not run” is a result", "A check passes, fails or did not run. The third never counts as a pass."],
          ["scale", "Limits are written down", "Each claim names what it doesn’t cover. These models are small, and they aren’t proofs of the kernel."],
        ]),
    },
    {
      id: "map",
      eyebrow: "The whole codebase",
      title: `${n(allCrates.reduce((a, c) => a + c.lines, 0))} lines. The red is *what to audit*.`,
      more: ["The rules for unsafe code", ref("32.1")],
      body: figure({
        name: "map",
        todo: `Every crate by size, and all ${unsafeSites} unsafe sites`,
        kind: "registry",
        source: "registries/unsafe_ledger.toml",
        body: map,
        foot: "Lines include tests. A site missing from the ledger fails the repository’s checks.",
      }),
    },
  ],
};
