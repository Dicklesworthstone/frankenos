import { inline } from "./highlight";
import { icon, type Icon } from "./icons";
import { escape } from "./layout";

/** A heading with one phrase picked out: `Stopping a job stops *all of it*.` */
export const title = (s: string) => escape(s).replace(/\*(.+?)\*/g, '<em class="g">$1</em>');

/** Inline copy: `code`, **bold** and [links](url). */
export const copy = (s: string) =>
  s
    .split(/`(.+?)`/)
    .map((part, i) =>
      i % 2
        ? `<code>${inline(part)}</code>`
        : escape(part)
            .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
            .replace(/\[(.+?)\]\((.+?)\)/g, (_, text, to) => `<a class="txt" href="${to}">${text}</a>`),
    )
    .join("");

/** How a figure knows what it shows. */
export type Evidence = "live" | "recorded" | "registry" | "design";
const EVIDENCE: Record<Evidence, [text: string, title: string]> = {
  live: ["Live", "Runs FrankenOS's own code in your browser, compiled to WebAssembly"],
  recorded: ["Recorded", "Copied from a run of the kernel in QEMU"],
  registry: ["From source", "Counted in the repository when this page was built"],
  design: ["Design", "How version 1.0 works, from the published plan"],
};
export const evidence = (kind: Evidence, source?: string) =>
  `<span class="tags">${source ? `<code class="src">${escape(source)}</code>` : ""}<span class="evd evd-${kind}" title="${EVIDENCE[kind][1]}">${EVIDENCE[kind][0]}</span></span>`;

export interface Figure {
  /** The module in src/figures/ that runs it. */
  name: string;
  /** What to do with it, or what it shows, in one line. */
  todo: string;
  kind: Evidence;
  source?: string;
  body: string;
  foot?: string;
  /** A drawing that needs no script. */
  still?: boolean;
}
export const figure = (f: Figure) =>
  `<figure class="fig fig-${f.name} reveal"${f.still ? "" : ` data-fig="${f.name}"`}><figcaption class="fig-head"><p class="todo">${copy(f.todo)}</p>${evidence(f.kind, f.source)}</figcaption><div class="fig-body">${f.body}</div>${f.foot ? `<p class="fig-foot">${copy(f.foot)}</p>` : ""}</figure>`;

export interface Section {
  id: string;
  eyebrow: string;
  title: string;
  kicker?: string;
  /** Where the plan goes into it: what the link says, and where it leads. */
  more?: [text: string, to: string];
  body: string;
}
export interface Chapter {
  id: string;
  /** Its name in the header. */
  nav: string;
  label: string;
  /** Its color, as #rrggbb. */
  hue: string;
  /** The rendered object beside its title: media/art/<art>.webp. Without one, the first figure follows at once. */
  art?: string;
  title: string;
  thesis: string;
  /** The numbers under its title. */
  facts?: [value: string, label: string][];
  sections: Section[];
}
/** For colors that need an opacity: `rgb(var(--wash) / 0.1)`. */
export const rgb = (hex: string) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16)).join(" ");
const section = (s: Section) =>
  `<section class="sec" id="${s.id}" aria-labelledby="${s.id}-title"><div class="wrap"><header class="sec-head reveal"><div><p class="kick small"><span class="joint" aria-hidden="true"></span>${escape(s.eyebrow)}</p><h3 class="d3" id="${s.id}-title">${title(s.title)}</h3>${s.kicker ? `<p class="kicker">${copy(s.kicker)}</p>` : ""}</div>${s.more ? `<a class="more" href="${s.more[1]}">${escape(s.more[0])}${icon("right")}</a>` : ""}</header>${s.body}</div></section>`;
export const chapter = (c: Chapter, i: number, art?: string) =>
  `<div class="chapter" data-chapter="${c.id}" style="--tone:${c.hue};--wash:${rgb(c.hue)}"><section class="opener${art ? "" : " plain"}" id="${c.id}" aria-labelledby="${c.id}-title"><span class="suture" aria-hidden="true"></span>${art ? `<div class="art" aria-hidden="true"><img src="${art}" alt="" width="1100" height="900" loading="lazy" decoding="async"></div>` : ""}<div class="wrap"><div class="opener-copy reveal"><p class="kick"><span class="no" aria-hidden="true">${String(i + 1).padStart(2, "0")}</span>${escape(c.label)}</p><h2 class="d2" id="${c.id}-title">${title(c.title)}</h2><p class="lede">${copy(c.thesis)}</p>${c.facts ? `<dl class="figures">${c.facts.map(([v, l]) => `<div><dt>${escape(l)}</dt><dd>${v}</dd></div>`).join("")}</dl>` : ""}${c.sections.length > 1 ? `<ul class="index">${c.sections.map((s) => `<li><a href="#${s.id}">${escape(s.eyebrow)}</a></li>`).join("")}</ul>` : ""}</div></div></section>${c.sections.map(section).join("")}</div>`;

/** Three or four short facts in a row, each with a sign. */
export const notes = (list: [glyph: Icon, heading: string, text: string][]) =>
  `<ul class="notes reveal">${list.map(([g, h, t]) => `<li>${icon(g)}<h4>${escape(h)}</h4><p>${copy(t)}</p></li>`).join("")}</ul>`;

export const button = (label: string, attrs: string, glyph?: Icon, kind = "") =>
  `<button type="button" class="btn sm ${kind}" ${attrs}>${glyph ? icon(glyph) : ""}<span>${escape(label)}</span></button>`;

/** A row of buttons of which one is chosen. */
export const seg = (name: string, label: string, options: [value: string, text: string][], chosen = options[0]![0]) =>
  `<div class="seg" role="group" aria-label="${escape(label)}" data-seg="${name}">${options
    .map(([v, text]) => `<button type="button" data-v="${v}" aria-pressed="${v === chosen}">${escape(text)}</button>`)
    .join("")}</div>`;

/** Whether something runs now, or the milestone it belongs to. */
export const due = (when: string) =>
  when.startsWith("G")
    ? `<span class="due" title="Part of milestone ${when}">${when}</span>`
    : `<span class="due now" title="Runs on the kernel today">${escape(when)}</span>`;

/** Data a figure reads from its own markup. */
export const embed = (name: string, data: unknown) =>
  `<script type="application/json" data-embed="${name}">${JSON.stringify(data).replaceAll("<", "\\u003c")}</script>`;
