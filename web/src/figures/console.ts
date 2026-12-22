/** One console session on two processors: recorded on x86-64, run now on the page's Arm64 machine. */
import { entries, run, whole } from "../client/machine";
import type { LogRecord } from "../session";
import { $, $$, embedded, onShow, reduced, sleep } from "./lib";

export default function twice(root: HTMLElement) {
  const { commands, records } = embedded<{ commands: string[]; records: LogRecord[] }>(root, "session");
  const rows = $$(root, "[data-row]");
  const say = $(root, "[data-say]");
  const go = $<HTMLButtonElement>(root, '[data-do="run"]');
  async function compare() {
    go.disabled = true;
    for (const r of rows) {
      delete r.dataset.state;
      $(r, ".mine").textContent = "················";
    }
    try {
      const { trace, ms } = whole(await run("console", { args: ["console"] }, `${commands.join("\n")}\n`));
      const mine = entries(trace);
      let same = 0;
      for (const [i, row] of rows.entries()) {
        const hash = mine[i]?.hash ?? "missing";
        $(row, ".mine").textContent = hash;
        const match = hash === records[i]!.hash;
        row.dataset.state = match ? "same" : "other";
        if (match) same++;
        if (!reduced) await sleep(170);
      }
      say.textContent = `${same} of ${rows.length} hashes are identical. The Arm64 run took ${Math.round(ms)} ms in this tab.`;
    } catch (error) {
      say.textContent = "The machine didn’t load. Run it again to retry.";
      console.error(error);
    } finally {
      go.disabled = false;
    }
  }
  go.addEventListener("click", () => void compare());
  let begun = false;
  onShow(root, (shown) => {
    if (!shown || begun) return;
    begun = true;
    void compare();
  });
}
