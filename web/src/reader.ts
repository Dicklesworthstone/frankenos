/** The plan's library, its reader, the search page and the error page. */
import { cardOf, numeral } from "./cards";
import { icon } from "./icons";
import { escape } from "./layout";
import { rgb, title as heading } from "./parts";
import { entries, groups, groupSlug, ref, version, words, type Entry } from "./plan";

const n = (v: number) => v.toLocaleString("en-US");
const tone = (e: Entry) => `--tone:${cardOf(e).hue};--wash:${rgb(cardOf(e).hue)}`;
const short = (g: string) => g.split(" · ")[0]!;
const day = new Date(`${version}T00:00:00Z`).toLocaleDateString("en-US", { dateStyle: "long", timeZone: "UTC" });

/** Subsections for the contents lists. Long chapters list their top level only. */
function outline(entry: Entry) {
  const two = entry.sub.filter((s) => s.level <= 3);
  return two.length <= 60 ? two : entry.sub.filter((s) => s.level === 2);
}
const contents = (entry: Entry) =>
  outline(entry)
    .map((s) => `<a href="#${s.id}"${s.level === 3 ? ' class="h3"' : ""}>${escape(s.title)}</a>`)
    .join("");

export function reader(entry: Entry, html: string) {
  const i = entries.indexOf(entry);
  const before = entries[i - 1];
  const after = entries[i + 1];
  const part = entries.filter((e) => e.group === entry.group);
  const facts = [
    [entry.words, "words", "word"],
    [entry.sub.length, "subsections", "subsection"],
    [entry.tables, "tables", "table"],
    [entry.figures, "listings", "listing"],
  ] as const;
  const toc = contents(entry);
  const name = `${entry.label} · ${entry.title}`;
  return `<div class="reader toned" style="${tone(entry)}"><aside class="rail part" aria-label="This part of the plan" data-pagefind-ignore><p class="micro">${escape(entry.group)}</p><nav aria-label="Sections in this part">${part
    .map(
      (e) =>
        `<a href="${e.url}"${e === entry ? ' aria-current="page"' : ""}><b>${escape(e.label.replace("Appendix ", ""))}</b>${escape(e.title)}</a>`,
    )
    .join("")}</nav></aside>
<article class="reading" data-pagefind-body><header><span class="numeral" aria-hidden="true" data-pagefind-ignore>${numeral(entry.label)}</span><nav class="crumbs" aria-label="Breadcrumb" data-pagefind-ignore><a href="/plan/">The plan</a><span aria-hidden="true">/</span><a href="/plan/#${groupSlug(entry.group)}">${escape(short(entry.group))}</a><span aria-hidden="true">/</span><span>${escape(entry.label)}</span></nav><h1 data-pagefind-meta="title">${escape(entry.title)}</h1><p class="gist" data-pagefind-ignore>${escape(cardOf(entry).line)}</p><p class="facts" data-pagefind-ignore>${facts
    .filter(([v]) => v > 0)
    .map(([v, many, one]) => `<span><b>${n(v)}</b> ${v === 1 ? one : many}</span>`)
    .join("")}<span>Updated ${day}</span></p><p class="designnote" data-pagefind-ignore>The plan describes the finished system in the present tense. For what works now, see <a class="txt" href="/#status">what runs today</a>.</p></header>${
    toc
      ? `<details class="inline-toc" id="contents" data-pagefind-ignore><summary>On this page<small>${outline(entry).length}</small></summary><div>${toc}</div></details>`
      : `<span id="contents"></span>`
  }<div class="prose">${html}</div><nav class="neighbors" aria-label="Previous and next" data-pagefind-ignore>${
    before ? `<a class="prev" href="${before.url}" rel="prev"><small>Previous · ${escape(before.label)}</small>${escape(before.title)}</a>` : ""
  }${
    after ? `<a class="next" href="${after.url}" rel="next"><small>Next · ${escape(after.label)}</small>${escape(after.title)}</a>` : ""
  }</nav></article>${
    toc
      ? `<aside class="rail toc" aria-label="This page" data-pagefind-ignore><p class="micro">On this page</p><nav aria-label="On this page: ${escape(name)}">${toc}</nav></aside>`
      : ""
  }</div>`;
}

export function readerDock(entry: Entry) {
  const i = entries.indexOf(entry);
  const step = (e: Entry | undefined, glyph: "left" | "right", label: string) =>
    e
      ? `<li><a href="${e.url}" aria-label="${label}: ${escape(`${e.label} ${e.title}`)}">${icon(glyph)}${label}</a></li>`
      : `<li><a href="/plan/">${icon("book")}Library</a></li>`;
  return `<li><a href="#contents" data-sheet>${icon("list")}Contents</a></li><li><a href="/search/" data-palette>${icon("search")}Search</a></li>${step(entries[i - 1], "left", "Previous")}${step(entries[i + 1], "right", "Next")}`;
}

const paths: [name: string, text: string, steps: [label: string, to: string][]][] = [
  ["In an hour", "The argument, who it is for, the architecture, and what could end the project.", [["Thesis", "0"], ["Users", "1"], ["Architecture", "5"], ["Gates", "33.2"], ["Risks", "34"]]],
  ["If you run agents", "What an agent may do, how approvals work, and how a swarm is run.", [["Security", "22"], ["Agents", "23"], ["Mux", "24.7"], ["Agent contract", "appendix-d"]]],
  ["If you write kernels", "The object model, scheduling, memory and the native system calls.", [["Frame", "6"], ["Nucleus", "7"], ["Scheduling", "8"], ["Memory", "9"], ["Native ABI", "10"]]],
  ["If you need Linux", "How unmodified programs run, and what happens to one that can’t.", [["Graft", "14"], ["FrankenLibC", "15"], ["Zones", "16"], ["Vessel", "12"], ["Coverage", "appendix-b"]]],
  ["State and storage", "Files, branches, the log, the queries over it, and updates.", [["Storage", "18"], ["Branches", "19"], ["Witness", "20"], ["Depot", "21"]]],
  ["How it gets checked", "Simulation, models, benchmarks, and the registry of invariants.", [["Verification", "29"], ["Performance", "30"], ["Invariants", "appendix-c"], ["Open questions", "35"]]],
];

/** `art` is the address of the picture beside the title. */
export function library(art: string) {
  return `<section class="lib-head"><div class="lib-art" aria-hidden="true"><img src="${art}" alt="" width="1100" height="900"></div><div class="wrap"><p class="kick">The plan · ${day}</p><h1 class="d2">${heading("The *whole design*.")}</h1><p class="lede">FrankenOS is specified in ${entries.length - 1} sections and appendices, about ${n(Math.round(words / 1000) * 1000)} words. Every bet states what would prove it wrong, and claims about existing code are tagged with how they were checked.</p><div class="cta"><a class="btn go" href="/search/" data-palette>${icon("search")}Search the plan</a><a class="btn" href="/plan.md" download>Download Markdown${icon("down")}</a></div></div></section>
<div class="wrap"><h2 class="sr">Where to start</h2><div class="paths three">${paths
    .map(
      ([name, text, steps]) =>
        `<div class="path toned" style="${tone(entries.find((e) => e.id === steps[0]![1].split(".")[0])!)}"><h3>${name}</h3><p>${text}</p><p class="steps">${steps.map(([l, to]) => `<a class="tag" href="${ref(to)}">${l}</a>`).join("")}</p></div>`,
    )
    .join("")}</div>
<label class="filter" data-filter hidden>${icon("search")}<span class="sr">Filter sections by title</span><input type="search" placeholder="Filter by title or topic" autocomplete="off" spellcheck="false"><output aria-live="polite">${entries.length}</output></label>
${groups
  .map((g) => {
    const list = entries.filter((e) => e.group === g);
    const [part, name] = g.split(" · ");
    return `<section class="shelf toned" id="${groupSlug(g)}" style="${tone(list[0]!)}"><header><span class="joint" aria-hidden="true"></span><h2>${escape(name ?? part!)}</h2><span>${name ? `${escape(part!)} · ` : ""}${list.length} ${list.length === 1 ? "section" : "sections"}</span></header><div class="cards">${list
      .map(
        (e) =>
          `<a class="card" href="${e.url}" data-topic="${escape(e.summary)}"><span class="numeral" aria-hidden="true">${numeral(e.label)}</span><span class="row"><b>${escape(e.label)}</b><span>${n(e.words)} words</span></span><strong>${escape(e.title)}</strong><p>${escape(cardOf(e).line)}</p></a>`,
      )
      .join("")}</div></section>`;
  })
  .join("")}</div>`;
}

export const search = `<div class="wrap searchpage"><h1 class="d2">${heading("Search the *plan*.")}</h1><form action="/search/" role="search"><div class="q">${icon("search")}<label class="sr" for="query">Search all sections and appendices</label><input type="search" id="query" name="q" placeholder="undo, taint, ext4, approval" maxlength="240" aria-describedby="query-help" autocomplete="off" spellcheck="false" autofocus></div><small id="query-help">Put quotation marks around an exact phrase.</small></form><p id="status" role="status"></p><div id="results"></div><noscript><p class="lede">Search needs JavaScript. <a class="txt" href="/plan/">Browse the plan instead.</a></p></noscript></div>`;

export const missing = `<div class="wrap simple"><p class="kick">404 · stale handle</p><h1 class="d2">${heading("Nothing *here*.")}</h1><p class="lede">This address doesn’t point to anything, or no longer does.</p><div class="cta"><a class="btn go" href="/">Go to the overview</a><a class="btn" href="/plan/">Browse the plan</a></div></div>`;
