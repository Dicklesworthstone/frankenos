/** Colour in a field that someone types in. */
import { paint, type Language } from "../highlight";

/** A longer text than this stays plain, so that typing never waits for the paint. */
const MOST = 60_000;

/**
 * A field can show its text in one colour only. So its own text turns see-through, and a painted copy lies
 * beneath it, letter under letter, and moves along when the field scrolls. The field stays an ordinary one,
 * with its caret, selection, undo and keyboard. Gives a function to call after a script changes the text.
 *
 * The field needs an `.editor` around it. Without this script it is a plain field.
 */
export function painted(field: HTMLTextAreaElement | HTMLInputElement, language: () => Language) {
  const box = field.parentElement!;
  const under = document.createElement("span");
  const ink = document.createElement("span");
  under.className = "ink";
  under.setAttribute("aria-hidden", "true");
  under.append(ink);
  field.before(under);
  const follow = () => (ink.style.transform = `translate(${-field.scrollLeft}px,${-field.scrollTop}px)`);
  const repaint = () => {
    const plain = field.value.length > MOST;
    box.toggleAttribute("data-painted", !plain);
    ink.innerHTML = plain ? "" : paint(field.value, language());
    follow();
  };
  field.addEventListener("input", repaint);
  field.addEventListener("scroll", follow, { passive: true });
  // Browsers do not report the scrolling of a one-line field. Its colours follow while anyone can move it.
  if (field instanceof HTMLInputElement) {
    let frame = 0;
    const watch = () => {
      follow();
      frame = field.matches(":hover, :focus") ? requestAnimationFrame(watch) : 0;
    };
    for (const event of ["focus", "blur", "pointerenter", "pointerdown"]) field.addEventListener(event, () => (frame ||= requestAnimationFrame(watch)));
  }
  repaint();
  return repaint;
}
