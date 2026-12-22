/** The unsafe sites on the map of the code, and the reason each one is sound. */
import { $, $$, embedded, esc } from "./lib";

export default function map(root: HTMLElement) {
  const sites = embedded<[at: string, why: string][]>(root, "sites");
  const dots = $$(root, "[data-site]");
  const say = $(root, "[data-say]");
  const resting = say.innerHTML;
  let marked: HTMLElement | undefined;
  const point = (dot?: HTMLElement) => {
    if (dot === marked) return;
    marked?.removeAttribute("data-at");
    marked = dot;
    if (!dot) return void (say.innerHTML = resting);
    dot.setAttribute("data-at", "");
    const [at, why] = sites[Number(dot.dataset.site)]!;
    say.innerHTML = `<code>${esc(at)}</code> ${esc(why)}`;
  };
  const tiles = $(root, ".tiles");
  tiles.addEventListener("pointerover", (e) => {
    const dot = (e.target as Element).closest<HTMLElement>("[data-site]");
    if (dot) point(dot);
  });
  tiles.addEventListener("click", (e) => {
    const dot = (e.target as Element).closest<HTMLElement>("[data-site]");
    if (dot) point(dot);
  });
  $(root, '[data-do="one"]').addEventListener("click", () => point(dots[Math.floor(Math.random() * dots.length)]));
}
