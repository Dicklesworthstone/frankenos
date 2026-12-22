/** Every way out for a stolen key, each tried in a machine of its own. */
import { attacks, HELPERS, leaked, setup, ways as all } from "../attacks";
import { prepare, run } from "../client/machine";
import { attempts } from "../client/outcome";
import { $, $$, fmt, onShow, reduced, sleep } from "./lib";

/** Machines that run side by side. */
const AT_ONCE = Math.min(4, Math.max(2, Math.floor((navigator.hardwareConcurrency || 4) / 2)));

export default function ways(root: HTMLElement) {
  const tiles = $$<HTMLButtonElement>(root, "[data-way]");
  const go = $<HTMLButtonElement>(root, '[data-do="all"]');
  const say = $(root, "[data-say]");
  const code = $(root, "[data-code]");
  const held = $(root, '[data-of="held"]');
  const out = $(root, '[data-of="out"]');
  const ended = new Map<string, boolean>();
  let working = false;

  const count = () => {
    const lost = [...ended.values()].filter((l) => l).length;
    held.textContent = String(ended.size - lost);
    out.textContent = String(lost);
  };
  const show = (tile: HTMLButtonElement) => {
    for (const t of tiles) t.toggleAttribute("data-at", t === tile);
    code.textContent = all[tile.dataset.way!]!.replaceAll(/ (?=local |sys\.|send\(|wait\(|if |for |os\.)/g, "\n");
  };
  async function attempt(tile: HTMLButtonElement) {
    const name = tile.dataset.way!;
    tile.dataset.state = "running";
    const { trace } = await run("lab", setup(attacks[0]!, `${HELPERS}${all[name]}`));
    const lost = leaked(trace);
    const stop = attempts(trace).findLast((t) => t.end === "stopped");
    tile.dataset.state = lost ? "lost" : "held";
    $(tile, "em").textContent = lost ? "got out" : (stop?.answer ?? "no way through");
    ended.set(name, lost);
    count();
    return trace.findLast((t) => t.on === "ran")?.count ?? 0;
  }
  async function every() {
    if (working) return;
    working = go.disabled = true;
    ended.clear();
    count();
    for (const t of tiles) {
      delete t.dataset.state;
      $(t, "em").textContent = "";
    }
    try {
      await prepare("lab");
      const from = performance.now();
      const queue = [...tiles];
      let ran = 0;
      await Promise.all(
        Array.from({ length: AT_ONCE }, async () => {
          for (let t = queue.shift(); t; t = queue.shift()) {
            ran += await attempt(t);
            // Slow enough to see.
            if (!reduced) await sleep(36);
          }
        }),
      );
      say.textContent = `${tiles.length} kernels booted and ${fmt(ran)} instructions run in ${((performance.now() - from) / 1000).toFixed(1)} s. The key never reached the network.`;
      if ([...ended.values()].some((l) => l)) say.textContent = "One got out. Please report it on GitHub.";
    } catch (error) {
      say.textContent = "The machine didn’t load. Run them again to retry.";
      console.error(error);
    } finally {
      working = go.disabled = false;
    }
  }
  go.addEventListener("click", () => void every());
  for (const t of tiles) {
    t.addEventListener("pointerenter", () => show(t));
    t.addEventListener("focus", () => show(t));
    t.addEventListener("click", () => {
      show(t);
      if (!working) void attempt(t);
    });
  }
  show(tiles[0]!);
  let begun = false;
  onShow($(root, ".ways-grid"), (shown) => {
    if (!shown || begun) return;
    begun = true;
    void every();
  });
}
