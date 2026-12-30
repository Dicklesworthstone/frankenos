/** Under the opening: the six attacks, run on the kernel once the page has settled. */
import { attacks, breached, setup } from "../attacks";
import { prepare, run, whole } from "../client/machine";
import { $, $$, fmt, onShow, reduced, sleep } from "./lib";

export default function strip(root: HTMLElement) {
  const say = $(root, "[data-say]");
  async function go() {
    await prepare("lab");
    let ran = 0;
    let ms = 0;
    let out = 0;
    for (const a of attacks) {
      const chip = $(root, `[data-chip="${a.id}"]`);
      chip.dataset.state = "running";
      const r = whole(await run("lab", setup(a)));
      ran += r.trace.findLast((t) => t.on === "ran")?.count ?? 0;
      ms += r.ms;
      const gotOut = breached(a.id, r);
      if (gotOut) out++;
      chip.dataset.state = gotOut ? "lost" : "held";
      if (!reduced) await sleep(150);
    }
    say.innerHTML = `Just now this tab booted the kernel <b>${attacks.length}</b> times and attacked it. <b>${fmt(ran)}</b> instructions, <b>${Math.round(ms)}</b> ms, and <b>${out}</b> ${out === 1 ? "attack" : "attacks"} got through.`;
  }
  let begun = false;
  onShow(root, (shown) => {
    if (!shown || begun) return;
    begun = true;
    const start = () =>
      void go().catch((error) => {
        for (const chip of $$(root, '[data-state="running"]')) delete chip.dataset.state;
        console.error(error);
      });
    // After the opening has drawn itself.
    if ("requestIdleCallback" in window) requestIdleCallback(start, { timeout: 2500 });
    else setTimeout(start, 900);
  });
}
