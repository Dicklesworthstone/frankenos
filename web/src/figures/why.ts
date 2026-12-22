/** The problem picker: one item open at a time. Beside the list on a desktop, under its own row on a phone. */
import { $, $$ } from "./lib";

export default function why(root: HTMLElement) {
  const items = $$(root, ".why-item");
  for (const item of items)
    $(item, "button").addEventListener("click", () => {
      for (const other of items) {
        const on = other === item;
        other.toggleAttribute("data-on", on);
        $(other, "button").setAttribute("aria-expanded", String(on));
      }
      // On a phone, closing an item above this one can carry it off the screen.
      const top = item.getBoundingClientRect().top;
      if (top < 70) scrollBy({ top: top - 90 });
    });
}
