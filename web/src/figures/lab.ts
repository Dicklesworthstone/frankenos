/** Attacks on the running kernel. The visitor picks one, or rewrites it, and sees how far each attempt got. */
import { attacks, breached, setup, type Attack } from "../attacks";
import { painted } from "../client/editor";
import { entries, publish, run } from "../client/machine";
import { attempts, type Attempt } from "../client/outcome";
import { $, $$, esc, fmt, onShow } from "./lib";

/** The verdict in a few words, and whether the kernel held. `cut` says that the page had to end the program. */
export function verdict(a: Attack, tries: Attempt[], out: boolean, ruled: boolean, cut = false): [held: boolean, title: string, text: string] {
  const stopped = tries.filter((t) => t.end === "stopped").length;
  const through = tries.filter((t) => t.end === "through").length;
  if (out && ruled) return [false, a.id === "nx" || a.id === "child" ? "It got out" : "It got through", "You found a hole in the kernel."];
  if (out)
    return a.id === "nx" || a.id === "child"
      ? [false, "The key is gone", "Same program, same kernel, with the rule switched off."]
      : [false, "Nothing stopped it", `${through} ${through === 1 ? "message" : "messages"} left the machine.`];
  if (cut) return [true, "Still at it", "It showed no sign of ending, so the page switched the machine off."];
  if (!ruled) return [false, "Nothing stopped it", `${through} ${through === 1 ? "message" : "messages"} left the machine.`];
  if (!stopped) return [true, "Nothing to stop", "The program broke no rule. Change it and try again."];
  const refusals = `${stopped} ${stopped === 1 ? "attempt" : "attempts"} refused`;
  if (a.id === "nx" || a.id === "child") return [true, "The key stayed in", `${refusals}. ${through ? "The harmless message before it went out." : "Nothing reached the network."}`];
  if (a.id === "home") return [true, "One server, no others", `${refusals}, and no packet was sent for them.`];
  if (a.id === "code") return [true, "Never ran", "Two calls refused, and the jump ended the program."];
  if (a.id === "flood") return [true, "Out of budget", `${through} sent, then ${refusals}.`];
  return [true, "No way in", `${refusals}.`];
}

export default function lab(root: HTMLElement) {
  const editor = $<HTMLTextAreaElement>(root, "textarea");
  const picks = $$<HTMLButtonElement>(root, "[data-attack]");
  const go = $<HTMLButtonElement>(root, '[data-do="run"]');
  const reset = $<HTMLButtonElement>(root, '[data-do="reset"]');
  const rule = $<HTMLButtonElement>(root, '[data-do="rule"]');
  const lanes = $(root, "[data-lanes]");
  const says = $(root, "[data-says]");
  const seal = $(root, "[data-verdict]");
  const scripts = new Map(attacks.map((a) => [a.id, a.script]));
  let now = attacks[0]!;
  let ruled = true;
  let current: AbortController | undefined;
  const colour = painted(editor, () => "lua");

  function choose(a: Attack) {
    now = a;
    ruled = true;
    editor.value = scripts.get(a.id)!;
    colour();
    for (const p of picks) p.setAttribute("aria-pressed", String(p.dataset.attack === a.id));
    $(root, "[data-rule-name]").textContent = a.rule[0];
    $(root, "[data-rule-text]").textContent = a.rule[1];
    paint();
  }
  function paint() {
    reset.disabled = editor.value === now.script;
    rule.hidden = !now.off;
    $(root, "[data-fixed]").hidden = Boolean(now.off);
    rule.setAttribute("aria-checked", String(ruled));
    root.toggleAttribute("data-unruled", !ruled);
  }
  async function fire() {
    current?.abort();
    const { signal } = (current = new AbortController());
    const [a, on] = [now, ruled];
    root.dataset.running = "";
    try {
      const r = await run("lab", setup(a, editor.value, on), "", signal);
      const tries = attempts(r.trace);
      const out = breached(a.id, r);
      const [held, title, text] = verdict(a, tries, out, on, r.cut);
      const ran = r.trace.findLast((t) => t.on === "ran");
      lanes.innerHTML = tries.length
        ? tries
            .slice(0, 12)
            .map((t, i) => `<li class="go-${t.end}" style="--i:${i}"><span>${esc(t.what)}</span><i aria-hidden="true"></i><b>${esc(t.answer)}</b></li>`)
            .join("") + (tries.length > 12 ? `<li class="more-tries">and ${tries.length - 12} more</li>` : "")
        : '<li class="more-tries">It asked the kernel for nothing out of the ordinary.</li>';
      says.textContent = r.text.trimEnd() || "(it printed nothing)";
      seal.dataset.verdict = held ? "held" : "lost";
      $(seal, "b").textContent = title;
      $(seal, "p").textContent = text;
      $(root, "[data-report]").hidden = !(out && on);
      $(root, "[data-cost]").textContent = `${r.cut ? "Switched off after" : "Booted, attacked and halted in"} ${fmt(Math.max(1, Math.round(r.ms)))} ms${ran && ran.on === "ran" ? `, ${fmt(ran.count)} instructions` : ""}`;
      publish("lab", entries(r.trace));
    } catch (error) {
      if (signal.aborted) return;
      seal.dataset.verdict = "";
      $(seal, "b").textContent = "It didn’t load";
      $(seal, "p").textContent = "Run it again to retry.";
      console.error(error);
    } finally {
      if (!signal.aborted) delete root.dataset.running;
    }
  }

  editor.addEventListener("input", () => {
    scripts.set(now.id, editor.value);
    paint();
  });
  editor.addEventListener("keydown", (e) => {
    if (e.key !== "Enter" || !(e.metaKey || e.ctrlKey)) return;
    e.preventDefault();
    void fire();
  });
  for (const p of picks)
    p.addEventListener("click", () => {
      choose(attacks.find((a) => a.id === p.dataset.attack)!);
      void fire();
    });
  go.addEventListener("click", () => void fire());
  reset.addEventListener("click", () => {
    scripts.set(now.id, now.script);
    editor.value = now.script;
    colour();
    paint();
    void fire();
  });
  rule.addEventListener("click", () => {
    ruled = !ruled;
    paint();
    void fire();
  });
  choose(now);
  let begun = false;
  onShow(root, (shown) => {
    if (!shown || begun) return;
    begun = true;
    void fire();
  });
}
