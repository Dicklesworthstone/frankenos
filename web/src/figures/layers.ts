/** The stack of layers: pick one to see what it holds. */
import { $$ } from "./lib";

export default function layers(root: HTMLElement) {
  const slabs = $$<HTMLButtonElement>(root, "[data-layer]");
  const panels = $$(root, "[data-panel]");
  for (const slab of slabs)
    slab.addEventListener("click", () => {
      for (const s of slabs) s.setAttribute("aria-pressed", String(s === slab));
      for (const p of panels) p.hidden = p.dataset.panel !== slab.dataset.layer;
    });
}
