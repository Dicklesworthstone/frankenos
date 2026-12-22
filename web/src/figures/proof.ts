/** The differential campaign and the planted bugs, run here. */
import { call } from "../client/engine";
import { $, $$, fmt, onShow, sleep } from "./lib";

const OPS = 64;
/** Schedules in one call: about 15 ms, so the page stays responsive between calls. */
const BATCH = 50;
const BATCHES = 20;

export default function proof(root: HTMLElement) {
  const of = (name: string) => $(root, `[data-of="${name}"]`);
  const run = $<HTMLButtonElement>(root, '[data-do="run"]');
  const plant = $<HTMLButtonElement>(root, '[data-do="plant"]');
  const bar = $(root, ".meter i");
  let first = 0;

  const campaign = async () => {
    if (run.disabled) return;
    run.disabled = true;
    root.dataset.running = "";
    let done = 0;
    let refused = 0;
    of("bad").textContent = "0";
    try {
      for (let i = 0; i < BATCHES; i++) {
        // Half at each page size, with new schedules on every run.
        const page = i % 2 ? 16384 : 4096;
        const r = await call<{ accepted: number; refused: Record<string, number> }>("campaign", { first, count: BATCH, page });
        if (i % 2) first += BATCH;
        done += BATCH * OPS;
        refused += Object.values(r.refused).reduce((a, b) => a + b, 0);
        of("ops").textContent = fmt(done);
        bar.style.transform = `scaleX(${(i + 1) / BATCHES})`;
        await sleep(20);
      }
      of("refused").textContent = `The kernel refused ${fmt(refused)} of them, and the model refused the same ones for the same reasons. `;
      $(run, "span").textContent = "Run 64,000 more";
    } catch (error) {
      // The engine reports a disagreement as an error that names the schedule.
      const why = error instanceof Error ? error.message : String(error);
      const differ = /^seed \d/.test(why);
      if (differ) of("bad").textContent = "1";
      of("refused").textContent = differ ? why : "The engine didn’t load. Run it again to retry.";
      console.error(error);
    }
    root.removeAttribute("data-running");
    run.disabled = false;
  };
  run.addEventListener("click", campaign);
  // The first run starts when the figure is reached.
  let started = false;
  onShow($(root, ".meter"), (shown) => {
    if (shown && !started) void campaign();
    started ||= shown;
  });

  const NAMES: Record<string, string> = {
    Budget: "budget",
    Quiescence: "leftovers",
    Settlement: "settlement",
    Rights: "rights",
    RefusalMutated: "refusal",
  };
  plant.addEventListener("click", async () => {
    plant.disabled = true;
    const rows = $$(root, "[data-bug]");
    for (const row of rows) {
      row.removeAttribute("data-caught");
      $(row, "em").textContent = "not run";
    }
    try {
      const { cases } = await call<{ cases: { id: string; clean: boolean; fault: string | null }[] }>("oracle");
      for (const row of rows) {
        await sleep(260);
        const c = cases.find((x) => x.id === row.dataset.bug)!;
        const caught = c.clean && c.fault !== null;
        row.dataset.caught = String(caught);
        $(row, "em").textContent = caught ? `caught by the ${NAMES[c.fault!] ?? c.fault} check` : "missed";
      }
    } finally {
      plant.disabled = false;
    }
  });
}
