/** Attacks on the running kernel. The visitor picks one, or rewrites it, and sees how far each attempt got. */
import { attacks, leaked, setup, type Attack } from "../attacks";
import { entries, publish, run } from "../client/machine";
import { attempts, type Attempt } from "../client/outcome";
import { $, $$, esc, fmt, onShow } from "./lib";

/** The verdict in a few words, and whether the kernel held. */
export function verdict(a: Attack, tries: Attempt[], out: boolean, ruled: boolean): [held: boolean, title: string, text: string] {
  const stopped = tries.filter((t) => t.end === "stopped").length;
  const through = tries.filter((t) => t.end === "through").length;
  if (out && ruled) return [false, "It got out", "You found a hole in the kernel."];
  if (out) return [false, "The key is gone", "Same program, same kernel, with the rule switched off."];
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
  let turn = 0;

  function choose(a: Attack) {
    now = a;
    ruled = true;
    editor.value = scripts.get(a.id)!;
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
    const mine = ++turn;
    const [a, on] = [now, ruled];
    root.dataset.running = "";
    try {
      const r = await run("lab", setup(a, editor.value, on));
      if (mine !== turn) return;
      const tries = attempts(r.trace);
      const out = leaked(r.trace);
      const [held, title, text] = verdict(a, tries, out, on);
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
      $(root, "[data-cost]").textContent = `Booted, attacked and halted in ${Math.max(1, Math.round(r.ms))} ms${ran && ran.on === "ran" ? `, ${fmt(ran.count)} instructions` : ""}`;
      publish("lab", entries(r.trace));
    } catch (error) {
      if (mine !== turn) return;
      seal.dataset.verdict = "";
      $(seal, "b").textContent = "It didn’t load";
      $(seal, "p").textContent = "Run it again to retry.";
      console.error(error);
    } finally {
      if (mine === turn) delete root.dataset.running;
    }
  }

  editor.addEventListener("input", () => {
    scripts.set(now.id, editor.value);
    paint();
  });
  // Tab indents, and Escape gives Tab back its usual meaning.
  let free = false;
  editor.addEventListener("focus", () => (free = false));
  editor.addEventListener("keydown", (e) => {
    if (e.key === "Escape") free = true;
    else if (e.key === "Tab" && !free && !e.shiftKey) {
      e.preventDefault();
      editor.setRangeText("  ", editor.selectionStart, editor.selectionEnd, "end");
      editor.dispatchEvent(new Event("input"));
    } else if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
      e.preventDefault();
      void fire();
    }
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
