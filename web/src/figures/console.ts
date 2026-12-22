/** The recorded session, one command at a time. */
import { $, $$, reduced } from "./lib";

export default function replay(root: HTMLElement) {
  const steps = $$<HTMLButtonElement>(root, "[data-step]");
  const turns = $$(root, "[data-turn]");
  const term = $(root, ".term");
  const next = $<HTMLButtonElement>(root, '[data-do="next"]');
  let at = 0;
  const show = (i: number) => {
    at = i;
    steps.forEach((s, j) => {
      if (j === i) s.setAttribute("aria-current", "step");
      else s.removeAttribute("aria-current");
      s.toggleAttribute("data-past", j < i);
    });
    turns.forEach((t, j) => {
      t.hidden = j > i;
      t.toggleAttribute("data-now", j === i);
    });
    $(root, "[data-at]").textContent = `${i + 1} of ${steps.length}`;
    $(next, "span").textContent = i === steps.length - 1 ? "Start again" : "Next command";
    const turn = turns[i]!;
    const top = turn.offsetTop + turn.offsetHeight - term.clientHeight + 24;
    term.scrollTo({ top: Math.max(0, top), behavior: reduced ? "auto" : "smooth" });
    // On a phone the commands are a strip that scrolls sideways.
    const strip = steps[i]!.closest("ol")!;
    const item = steps[i]!.parentElement!;
    if (strip.scrollWidth > strip.clientWidth) strip.scrollTo({ left: item.offsetLeft - 16, behavior: reduced ? "auto" : "smooth" });
  };
  steps.forEach((s, i) => s.addEventListener("click", () => show(i)));
  next.addEventListener("click", () => show((at + 1) % steps.length));
  // Opens on the restart, with the service's first life above it.
  show(3);
}
