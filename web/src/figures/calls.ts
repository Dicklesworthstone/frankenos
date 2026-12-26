/** The Linux system calls the project catalogues, and which of them the kernel answers. */
import { watchCalls } from "../client/machine";
import type { Call } from "../facts";
import { $, $$, embedded, esc } from "./lib";

export default function calls(root: HTMLElement) {
  const list = embedded<Call[]>(root, "calls");
  const say = $(root, "[data-say]");
  const input = $<HTMLInputElement>(root, "input");
  const resting = say.innerHTML;
  const cells = new Map<number, HTMLElement>();
  for (const section of $$(root, "[data-family]")) {
    const box = $(section, ".cells");
    // Answered calls first, so each family reads as a bar that is partly filled.
    const mine = list.flatMap((c, i) => (c.family === section.dataset.family ? [i] : []));
    mine.sort((a, b) => Number(list[b]!.answered) - Number(list[a]!.answered) || a - b);
    for (const i of mine) {
      const cell = document.createElement("i");
      cell.dataset.i = String(i);
      cell.className = list[i]!.answered ? "on" : section.dataset.family === "Refused by design" ? "no" : "";
      cells.set(i, cell);
      box.append(cell);
    }
  }
  const describe = (c: Call) => {
    const numbers = [c.x86 !== null && `x86-64 ${c.x86}`, c.arm !== null && `Arm64 ${c.arm}`].filter(Boolean).join(", ");
    return `<b>${esc(c.name)}</b> ${c.answered ? "is answered" : c.family === "Refused by design" ? "is refused by design" : "isn’t answered yet"}${numbers ? ` <small>${numbers}</small>` : ""}`;
  };
  const search = () => {
    const term = input.value.trim().toLowerCase();
    const hits = term ? list.flatMap((c, i) => (c.name.includes(term) ? [i] : [])) : [];
    root.toggleAttribute("data-searching", Boolean(term));
    for (const [i, cell] of cells) cell.toggleAttribute("data-hit", hits.includes(i));
    const exact = hits.find((i) => list[i]!.name === term);
    if (!term) say.innerHTML = resting;
    else if (!hits.length) say.innerHTML = `Nothing called <b>${esc(term)}</b>`;
    else if (exact !== undefined || hits.length === 1) say.innerHTML = describe(list[exact ?? hits[0]!]!);
    else say.innerHTML = `<b>${hits.filter((i) => list[i]!.answered).length}</b> of ${hits.length} answered: ${hits.slice(0, 5).map((i) => esc(list[i]!.name)).join(", ")}${hits.length > 5 ? "…" : ""}`;
  };
  input.addEventListener("input", search);

  // The calls that programs on this page have made light up.
  const count = $(root, "[data-used]");
  watchCalls((used) => {
    let n = 0;
    for (const [i, cell] of cells) {
      const { arm } = list[i]!;
      const hit = arm !== null && used.has(arm);
      cell.toggleAttribute("data-lit", hit);
      if (hit) n++;
    }
    count.textContent = String(n);
  });

  let marked: HTMLElement | undefined;
  const point = (cell?: HTMLElement) => {
    if (cell === marked) return;
    marked?.removeAttribute("data-at");
    marked = cell;
    if (!cell) return search();
    cell.setAttribute("data-at", "");
    say.innerHTML = describe(list[Number(cell.dataset.i)]!);
  };
  const map = $(root, "[data-map]");
  const under = (e: Event) => (e.target as Element).closest<HTMLElement>("i[data-i]") ?? undefined;
  // The line of text is a live region: a pointer sweeping the map would flood a screen reader.
  map.addEventListener("pointerenter", () => say.removeAttribute("aria-live"));
  map.addEventListener("pointerover", (e) => {
    const cell = under(e);
    if (cell) point(cell);
  });
  map.addEventListener("pointerleave", () => {
    point();
    say.setAttribute("aria-live", "polite");
  });
}
