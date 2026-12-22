/** Three operations, followed hop by hop. Everything is readable without playing it. */
import { $, $$, onShow, reduced, seg } from "./lib";

export default function life(root: HTMLElement) {
  const trips = $$(root, "[data-trip]");
  const play = $<HTMLButtonElement>(root, '[data-do="play"]');
  let timer = 0;
  let trip = trips[0]!;
  const hops = () => $$(trip, ".hops > li");
  const stop = () => {
    clearTimeout(timer);
    timer = 0;
    root.removeAttribute("data-playing");
    for (const h of $$(root, ".hops > li")) h.removeAttribute("data-now"), h.removeAttribute("data-past");
    $(play, "span").textContent = "Play";
  };
  const start = () => {
    stop();
    root.setAttribute("data-playing", "");
    $(play, "span").textContent = "Stop";
    const list = hops();
    const step = (i: number) => {
      list.forEach((h, j) => {
        h.toggleAttribute("data-now", j === i);
        h.toggleAttribute("data-past", j < i);
      });
      timer = window.setTimeout(() => (i + 1 < list.length ? step(i + 1) : stop()), i + 1 < list.length ? 1500 : 2600);
    };
    step(0);
  };
  seg(root, "trip", (v) => {
    trip = trips.find((t) => t.dataset.trip === v)!;
    for (const t of trips) t.hidden = t !== trip;
    if (timer) start();
  });
  play.addEventListener("click", () => (timer ? stop() : start()));
  // Plays once by itself when it is first reached.
  let seen = reduced;
  onShow($(root, ".life"), (shown) => {
    if (!shown && timer) stop();
    if (shown && !seen) start();
    seen ||= shown;
  });
}
