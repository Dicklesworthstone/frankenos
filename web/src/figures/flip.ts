/** One flipped bit in a program on the disk, and a kernel that will not start it. */
import { attacks, setup } from "../attacks";
import { about, prepare, run } from "../client/machine";
import { $, $$, fmt } from "./lib";

const SHOWN = 160;
const hex = (n: number) => n.toString(16).padStart(2, "0");

export default async function flip(root: HTMLElement) {
  const [, image] = await prepare("lab");
  const disk = about().disks.lab;
  const program = image.slice(disk.at, disk.at + disk.bytes);
  const grid = $(root, "[data-bytes]");
  const say = $(root, "[data-say]");
  const start = $<HTMLButtonElement>(root, '[data-do="boot"]');
  const mend = $<HTMLButtonElement>(root, '[data-do="mend"]');
  // Far enough in to be code. Which part is shown changes from visit to visit.
  let from = 65536 + 16 * Math.floor(Math.random() * 8000);
  let hit: { byte: number; bit: number } | undefined;
  let turn = 0;

  const cells = Array.from({ length: SHOWN }, (_, i) => {
    const b = document.createElement("button");
    b.type = "button";
    b.addEventListener("click", () => void set({ byte: from + i, bit: Math.floor(Math.random() * 8) }));
    return b;
  });
  grid.append(...cells);
  // The grid is one stop for the Tab key, and the arrows move inside it.
  cells.forEach((c, i) => (c.tabIndex = i ? -1 : 0));
  grid.addEventListener("keydown", (e) => {
    const at = cells.indexOf(document.activeElement as HTMLButtonElement);
    const row = getComputedStyle(grid).gridTemplateColumns.split(" ").length;
    const to = at + ({ ArrowLeft: -1, ArrowRight: 1, ArrowUp: -row, ArrowDown: row }[e.key] ?? 0);
    if (at < 0 || to === at || !cells[to]) return;
    e.preventDefault();
    cells[at]!.tabIndex = -1;
    cells[to].tabIndex = 0;
    cells[to].focus();
  });
  const bars = (name: string) => $$(root, `[data-hash="${name}"] i`);
  const pin = disk.sha256.match(/../g)!;
  const colour = (els: HTMLElement[], bytes: string[]) =>
    els.forEach((el, i) => {
      const v = parseInt(bytes[i]!, 16);
      el.style.setProperty("--h", `${18 + (v / 255) * 78}%`);
      el.toggleAttribute("data-off", bytes[i] !== pin[i]);
    });
  colour(bars("pin"), pin);
  $(root, '[data-hex="pin"]').textContent = disk.sha256.slice(0, 16);

  async function paint() {
    const copy = program.slice();
    if (hit) copy[hit.byte]! ^= 1 << hit.bit;
    // A bit flipped elsewhere brings its own surroundings into view.
    if (hit && (hit.byte < from || hit.byte >= from + SHOWN)) from = Math.min(Math.floor(hit.byte / 16) * 16 - SHOWN / 2, disk.bytes - SHOWN);
    $(root, "[data-at]").textContent = `bytes ${fmt(from)} to ${fmt(from + SHOWN)} of ${fmt(disk.bytes)}`;
    cells.forEach((c, i) => {
      const at = from + i;
      c.textContent = hex(copy[at]!);
      c.toggleAttribute("data-hit", hit?.byte === at);
      c.setAttribute("aria-label", `Byte ${fmt(at)}, ${hex(copy[at]!)}. Flip a bit`);
    });
    const digest = [...new Uint8Array(await crypto.subtle.digest("SHA-256", copy))].map(hex);
    colour(bars("now"), digest);
    $(root, '[data-hex="now"]').textContent = digest.join("").slice(0, 16);
    mend.disabled = !hit;
    return digest.filter((d, i) => d !== pin[i]).length;
  }
  async function set(next?: { byte: number; bit: number }) {
    hit = next;
    await paint();
    await boot();
  }
  async function boot() {
    const mine = ++turn;
    root.dataset.running = "";
    const quiet = { ...attacks[0]!, script: 'print("Hello from Lua " .. _VERSION:sub(5))' };
    const r = await run("lab", { ...setup(quiet), ...(hit && { flip: hit }) });
    if (mine !== turn) return;
    delete root.dataset.running;
    const stop = r.trace.find((t) => t.on === "stop" && t.text !== "reason=loaded_status");
    root.dataset.end = stop ? "refused" : "started";
    $(root, "[data-result]").textContent = stop ? "Refused" : "Started";
    say.textContent = stop
      ? `Bit ${hit!.bit} of byte ${fmt(hit!.byte)} is flipped. The program ran 0 instructions.`
      : `The hashes match, so it runs. It says “${r.text.trim()}”.`;
  }
  start.addEventListener("click", () => void set({ byte: Math.floor(4096 + Math.random() * (disk.bytes - 4096)), bit: Math.floor(Math.random() * 8) }));
  mend.addEventListener("click", () => void set());
  await set();
}
