/** What an agent can reach from where it runs: a ring of things it might want, and what stands between. */
import type { Asset, Reach } from "../chapters/risk";
import { $, $$, embedded, esc, seg } from "./lib";

const PLACES = ["linux", "box", "vm", "fos"];
const NAMES = ["On your account", "In a container", "In its own VM", "On FrankenOS"];
const WORD: Record<Reach, string> = { open: "wide open", yours: "up to you", ruled: "checked", none: "out of reach" };
const [CX, CY, RING] = [320, 300, 218];
/** How far from the agent a line gets, as a share of the way. */
const STOP: Record<Reach, number> = { open: 1, yours: 1, ruled: 0.52, none: 0.52 };

export default function reach(root: HTMLElement) {
  const assets = embedded<Asset[]>(root, "assets");
  const svg = $<SVGElement>(root, ".reach-map svg");
  const rows = $$(root, "[data-row]");
  const say = $(root, "[data-say]");
  // Beginning at the top, clockwise.
  const spot = (i: number, r: number): [number, number] => {
    const a = (i / assets.length) * Math.PI * 2 - Math.PI / 2;
    return [CX + Math.cos(a) * r, CY + Math.sin(a) * r];
  };
  const f = (v: number) => v.toFixed(1);
  const hex = (r: number) => Array.from({ length: 6 }, (_, i) => [CX + Math.cos((i * Math.PI) / 3 + Math.PI / 6) * r, CY + Math.sin((i * Math.PI) / 3 + Math.PI / 6) * r].map(f).join(" ")).join("L");
  svg.innerHTML = `<path class="wall" d="M${hex(118)}Z"/>${assets
    .map((a, i) => {
      const [x1, y1] = spot(i, 58);
      const [x2, y2] = spot(i, RING - 30);
      const [x, y] = spot(i, RING);
      const [gx, gy] = spot(i, 58 + (RING - 30 - 58) * STOP.ruled);
      const icon = $(rows[i]!, "svg").innerHTML;
      const below = y >= CY - 4;
      return `<g data-asset="${i}"><path class="track" d="M${f(x1)} ${f(y1)}L${f(x2)} ${f(y2)}"/><path class="reach-line" pathLength="1" d="M${f(x1)} ${f(y1)}L${f(x2)} ${f(y2)}"/><circle class="gate" cx="${f(gx)}" cy="${f(gy)}" r="7"/><circle class="spot" cx="${f(x)}" cy="${f(y)}" r="27"/><g class="glyph" transform="translate(${f(x - 12)} ${f(y - 12)})">${icon}</g><text x="${f(x)}" y="${f(below ? y + 46 : y - 37)}">${esc(a.name)}</text></g>`;
    })
    .join("")}<circle class="agent" cx="${CX}" cy="${CY}" r="46"/><g class="glyph agent-glyph" transform="translate(${CX - 21} ${CY - 26}) scale(1.75)"><rect x="5" y="7" width="14" height="11" rx="3"/><path d="M12 3v4M9.5 12h.01M14.5 12h.01"/></g><text class="agent-name" x="${CX}" y="${CY + 28}">agent</text>`;
  const groups = $$<SVGElement>(svg, "[data-asset]");
  let place = 0;
  let held = -1;

  const tell = (i: number) => {
    const a = assets[i]!;
    const [kind, why] = a.cells[place]!;
    say.dataset.kind = kind;
    say.innerHTML = `<b>${esc(a.name)}: ${WORD[kind]}</b><span>${esc(why)}</span>`;
    rows.forEach((r, j) => r.toggleAttribute("data-at", i === j));
    groups.forEach((g, j) => g.toggleAttribute("data-at", i === j));
  };
  const paint = () => {
    root.dataset.place = PLACES[place];
    const count: Record<Reach, number> = { open: 0, yours: 0, ruled: 0, none: 0 };
    assets.forEach((a, i) => {
      const [kind] = a.cells[place]!;
      count[kind]++;
      groups[i]!.dataset.reach = kind;
      $<SVGElement>(groups[i]!, ".reach-line").style.strokeDashoffset = String(1 - STOP[kind]);
    });
    for (const [k, v] of Object.entries(count)) $(root, `[data-n="${k}"]`).textContent = String(v);
    for (const cell of $$(root, "[data-col]")) cell.toggleAttribute("data-on", cell.dataset.col === PLACES[place]);
    if (held >= 0) tell(held);
    else {
      delete say.dataset.kind;
      say.innerHTML = `<b>${NAMES[place]}, ${count.open ? `${count.open === assets.length ? "all twelve are" : count.open === 1 ? "one is" : `${count.open} are`} wide open` : "nothing is wide open"}.</b><span>Pick one to see what stands in the way.</span>`;
    }
  };
  const pick = seg(root, "place", (v) => {
    place = PLACES.indexOf(v);
    paint();
  });
  rows.forEach((row, i) => {
    row.addEventListener("click", (e) => {
      const col = (e.target as Element).closest<HTMLElement>("td")?.dataset.col;
      if (col) {
        place = PLACES.indexOf(col);
        pick.set(col);
      }
      held = i;
      paint();
    });
    row.addEventListener("pointerenter", (e) => {
      if (e.pointerType === "mouse") tell(i);
    });
  });
  groups.forEach((g, i) => {
    g.addEventListener("click", () => {
      held = i;
      paint();
    });
    g.addEventListener("pointerenter", (e) => {
      if ((e as PointerEvent).pointerType === "mouse") tell(i);
    });
  });
  const leave = () => {
    rows.forEach((r) => r.removeAttribute("data-at"));
    groups.forEach((g) => g.removeAttribute("data-at"));
    paint();
  };
  $(root, "tbody").addEventListener("pointerleave", leave);
  svg.addEventListener("pointerleave", leave);
  paint();
}
