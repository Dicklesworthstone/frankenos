/** Splits the plan into pages, links its cross-references and renders it. */
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import MarkdownIt from "markdown-it";
import { escape, repo } from "./layout";

type Token = ReturnType<typeof md.parse>[number];
interface Env {
  /** Inside a link or a heading, where no further links may be added. */
  links?: number;
  heading?: number;
  entry?: Entry;
  used?: Set<string>;
}

export interface Entry {
  id: string;
  title: string;
  /** "§25" or "Appendix C". */
  label: string;
  group: string;
  start: number;
  url: string;
  summary: string;
  words: number;
  tables: number;
  figures: number;
  sub: { title: string; id: string; level: number }[];
  body: Token[];
}
export interface Definition {
  id: string;
  entry: Entry;
  text: string;
  href: string;
}

const root = resolve(import.meta.dir, "../..");
export const planFile = "COMPREHENSIVE_PLAN_FOR_FRANKENOS.md";
export const bytes = readFileSync(join(root, planFile));
const source = bytes.toString("utf8");
const lines = source.split("\n");
/** The day the plan last changed. */
export const version = Bun.spawnSync(["git", "log", "-1", "--format=%cs", "--", planFile], { cwd: root }).stdout.toString().trim();
if (!version) throw Error("git has no date for the plan.");

const md = new MarkdownIt({ html: false, linkify: true, typographer: false });
md.linkify.set({ fuzzyLink: false, fuzzyEmail: false });

const plain = (t: Token) =>
  (t.children ?? [])
    .map((c) => (c.type === "softbreak" || c.type === "hardbreak" ? " " : c.type === "text" || c.type === "code_inline" ? c.content : ""))
    .join("");
const clip = (s: string, n: number) => {
  if (s.length <= n) return s;
  const cut = s.slice(0, n);
  const stop = Math.max(cut.lastIndexOf(". "), cut.lastIndexOf("; "));
  return stop > n * 0.55 ? cut.slice(0, stop + 1).replace(/;$/, ".") : `${cut.slice(0, cut.lastIndexOf(" "))}…`;
};

/* ---------- Sections ---------- */
export const entries: Entry[] = [];
let group = "Overview";
const add = (id: string, title: string, label: string, start: number) =>
  entries.push({ id, title, label, start, group, url: `/plan/${id}/`, summary: "", words: 0, tables: 0, figures: 0, sub: [], body: [] });
add("introduction", "How to read the plan", "Start", 0);
for (const [i, t] of md.parse(source, {}).entries()) {
  if (t.type !== "heading_open" || (t.tag !== "h1" && t.tag !== "h2")) continue;
  const heading = lines[t.map![0]]!.replace(/^#+ /, "").trim();
  if (t.tag === "h1") {
    const part = heading.match(/^Part (\S+) — (.+)$/);
    if (part) group = `Part ${part[1]} · ${part[2]}`;
    else if (heading === "Appendices") group = heading;
    else if (i > 0) throw Error(`An unexpected top-level heading: ${heading}`);
    continue;
  }
  const m = heading.match(/^(\d+)\. (.+)$/);
  const a = heading.match(/^Appendix ([A-Z]) — (.+)$/);
  if (m) add(m[1]!, m[2]!, `§${m[1]}`, t.map![0]);
  else if (a) add(`appendix-${a[1]!.toLowerCase()}`, a[2]!, `Appendix ${a[1]}`, t.map![0]);
}
// Move each part divider to its opening chapter, preserving every intervening line.
for (const p of entries.slice(1)) {
  let i = p.start - 1;
  while (i > 0 && !lines[i]!.trim()) i--;
  if (/^# (Part |Appendices$)/.test(lines[i]!)) p.start = i;
}
if (entries.length < 40 || new Set(entries.map((p) => p.id)).size !== entries.length)
  throw Error(`The plan's structure changed: ${entries.length} entries`);
const chunks = entries.map((p, i) => lines.slice(p.start, entries[i + 1]?.start ?? lines.length).join("\n"));
if (chunks.join("\n") !== source) throw Error("Incomplete plan segmentation");
export const groups = [...new Set(entries.map((e) => e.group))];
export const groupSlug = (g: string) => `part-${groups.indexOf(g)}`;
const count = (s: string) => s.split(/\s+/).filter(Boolean).length;
export const words = chunks.reduce((n, c) => n + count(c), 0);

/* ---------- Headings, references and definitions ---------- */
const refs = new Map<string, string>();
/** GitHub's own address for each heading, which the plan's internal links use. */
const slugs = new Map<string, string>();
const candidates = new Map<string, { entry: Entry; token: Token; text: string; score: number }[]>();
const ID = /^(?:[A-Z]{1,8}(?:-[A-Z]+)*-\d+[a-z]?|[A-Z]{3}\.\d{2})$/;
const slug = (s: string) => s.toLowerCase().replace(/[^\p{L}\p{N}\s_-]/gu, "").trim().replace(/\s/g, "-");
for (const [i, p] of entries.entries()) {
  refs.set(p.id, p.url);
  const block = md.parse(chunks[i]!, {});
  const ids = new Set<string>();
  p.words = count(chunks[i]!);
  for (let j = 0; j < block.length; j++) {
    const t = block[j]!;
    if (t.type === "table_open") p.tables++;
    if (t.type === "fence" || t.type === "code_block") p.figures++;
    if (t.type !== "heading_open") continue;
    const inline = block[j + 1]!;
    if (t.tag === "h1" || (p.id !== "introduction" && t.tag === "h2")) {
      if (t.tag === "h2") slugs.set(slug(inline.content), p.url);
      block.splice(j, 3);
      j--;
      continue;
    }
    const text = plain(inline);
    const match = text.match(/^(\d+(?:\.\d+)+|[A-Z]\.\d+(?:\.\d+)*)\b/);
    let id = match ? `s-${match[1]!.toLowerCase()}` : slug(text);
    if (ids.has(id)) id += `-${j}`;
    ids.add(id);
    t.attrSet("id", id);
    p.sub.push({ title: text, id, level: Number(t.tag[1]) });
    slugs.set(slug(inline.content), `${p.url}#${id}`);
    if (match) refs.set(match[1]!, `${p.url}#${id}`);
  }
  // A rule at the end of a chapter separates it from the next one, which is now another page.
  while (block.length && block.at(-1)!.type === "hr") block.pop();
  // The document outline starts one level under the page title and never skips a level.
  const least = Math.min(...p.sub.map((s) => s.level));
  let before = 1;
  for (const [j, t] of block.entries()) {
    if (t.type !== "heading_open") continue;
    const sub = p.sub.find((s) => s.id === t.attrGet("id"));
    if (!sub) continue;
    const level = Math.min(before + 1, sub.level - least + 2, 6);
    before = sub.level = level;
    t.tag = `h${level}`;
    block.slice(j).find((x) => x.type === "heading_close")!.tag = t.tag;
  }
  // Where an identifier is defined: a table row that opens with it, or a paragraph set in bold.
  const note = (id: string, token: Token, text: string, score: number) =>
    (candidates.get(id) ?? candidates.set(id, []).get(id)!).push({ entry: p, token, text, score });
  for (const [j, t] of block.entries()) {
    if (t.type === "tr_open" && block[j + 1]?.type === "td_open") {
      const id = block[j + 2]!.content.replace(/[`*]/g, "").trim();
      if (!ID.test(id)) continue;
      const cells: string[] = [];
      for (let k = j + 4; block[k]!.type !== "tr_close"; k++)
        if (block[k]!.type === "inline") cells.push(plain(block[k]!).trim());
      const text = cells.filter((c) => c && c !== "—").join(" · ");
      note(id, t, text, text.length + (p.id.startsWith("appendix") ? 0 : 400));
    } else if ((t.type === "paragraph_open" || t.type === "list_item_open") && t.level < 3) {
      const inline = block[j + (t.type === "paragraph_open" ? 1 : 2)];
      const id = inline?.type === "inline" && inline.content.match(/^\*\*([A-Z]{1,8}-\d+)\b/)?.[1];
      if (id) note(id, t, plain(inline).replace(id, "").replace(/^[\s.:·—]+/, ""), 2000);
    }
  }
  p.body = block;
  const first = block.findIndex((t, j) => t.type === "paragraph_open" && t.level === 0 && plain(block[j + 1]!).length > 60);
  if (first >= 0) p.summary = clip(plain(block[first + 1]!).replace(/\s+/g, " "), 190);
}
export const definitions = new Map<string, Definition>();
for (const [id, list] of candidates) {
  const best = list.reduce((a, b) => (b.score > a.score ? b : a));
  let anchor = best.token.attrGet("id");
  if (!anchor) best.token.attrSet("id", (anchor = id.toLowerCase().replace(".", "-")));
  const href = `${best.entry.url}#${anchor}`;
  definitions.set(id, { id, entry: best.entry, text: clip(best.text.replace(/\s+/g, " "), 340), href });
  if (!refs.has(id)) refs.set(id, href);
}

/** The address of a section, appendix or identifier. An unknown one stops the build. */
export function ref(id: string) {
  const href = refs.get(id);
  if (!href) throw Error(`The plan has no ${id}`);
  return href;
}
/** The nearest published heading: §25.13.2 falls back to §25.13, and D.4 to Appendix D. */
function near(n: string) {
  for (let s = n; s; s = s.slice(0, Math.max(0, s.lastIndexOf(".")))) {
    const href = refs.get(s) ?? refs.get(`appendix-${s.toLowerCase()}`);
    if (href) return href;
  }
}

/* ---------- Rendering ---------- */
const LABELS: Record<string, string> = {
  OBSERVED: "Verified in source, manifests or checked-in evidence",
  REPORTED: "Stated by a project’s own documents, not independently verified",
  TARGET: "A commitment bound to a gate or a benchmark lane. It is not a measurement",
  HYPOTHESIS: "A bet that may be wrong, paired with the condition that would end it",
  OPEN: "Undecided, with the default that applies if it stays that way",
};
const chip = (k: string, text = k) =>
  `<span class="ev ev-${k.toLowerCase()}" title="${LABELS[k]}">${escape(text)}</span>`;
const PATTERN =
  /§(\d+(?:\.\d+)*|[A-F]\.\d+(?:\.\d+)*)|\bAppendix ([A-F](?:\.\d+)*)\b|\b([A-Z]{1,8}(?:-[A-Z]+)*-\d+[a-z]?|[A-Z]{3}\.\d{2})\b/g;
type Rule = (ts: Token[], i: number, options: typeof md.options, env: Env, self: typeof md.renderer) => string;
const rules = md.renderer.rules as Record<string, Rule>;
const idLink = (id: string, inner: string, env: Env) => {
  env.used?.add(id);
  return `<a class="id" href="${definitions.get(id)!.href}" data-id="${id}">${inner}</a>`;
};
rules.text = (ts, i, _, env) => {
  const s = escape(ts[i]!.content);
  if (env.links || env.heading) return s;
  return s.replace(PATTERN, (text, section, appendix, id) => {
    if (id) return definitions.has(id) ? idLink(id, text, env) : text;
    const href = near(section ?? appendix);
    return href ? `<a class="xref" href="${href}">${text}</a>` : text;
  });
};
rules.code_inline = (ts, i, _, env) => {
  const s = ts[i]!.content;
  const tag = s.match(/^\[(OBSERVED|REPORTED|TARGET|HYPOTHESIS|OPEN)\b(.*)\]$/);
  if (tag) return chip(tag[1]!, tag[1]! + tag[2]!);
  const html = `<code>${escape(s)}</code>`;
  return !env.links && !env.heading && definitions.has(s) ? idLink(s, html, env) : html;
};
rules.link_open = (ts, i, options, env, self) => {
  env.links = (env.links ?? 0) + 1;
  const href = String(ts[i]!.attrGet("href") ?? "");
  if (href.startsWith("#")) ts[i]!.attrSet("href", slugs.get(href.slice(1)) ?? "/plan/");
  else if (!/^[a-z]+:/i.test(href)) ts[i]!.attrSet("href", `${repo}/blob/main/${href.replace(/^\.\//, "")}`);
  return self.renderToken(ts, i, options);
};
rules.link_close = (ts, i, options, env, self) => {
  env.links = (env.links ?? 1) - 1;
  return self.renderToken(ts, i, options);
};
rules.heading_open = (ts, i, options, env, self) => {
  env.heading = 1;
  return self.renderToken(ts, i, options);
};
rules.heading_close = (ts, i, _, env) => {
  env.heading = 0;
  const id = ts[i - 2]!.attrGet("id");
  return `${id ? `<a class="anchor" href="#${id}" aria-hidden="true" tabindex="-1"></a>` : ""}</${ts[i]!.tag}>\n`;
};
rules.table_open = (ts, i) => {
  const heads: string[] = [];
  for (let k = i; ts[k]!.type !== "thead_close"; k++) if (ts[k]!.type === "inline") heads.push(plain(ts[k]!).trim());
  // Wide enough that a long cell is not squeezed into a column of single words.
  const width = [0, 20, 32, 46, 58, 70, 82][heads.length] ?? heads.length * 12.5;
  const name = heads.filter(Boolean).slice(0, 3).join(", ") || "Details";
  return `<div class="tablewrap wide"><div class="tablescroll" tabindex="0" role="region" aria-label="${escape(`Table: ${name}`)}"><table style="--tw:${width}rem"${heads.some(Boolean) ? "" : ' class="headless"'}>`;
};
rules.table_close = () => "</table></div></div>\n";

const KEYWORDS: Record<string, string> = {
  rust: "pub|fn|struct|enum|impl|trait|for|let|mut|const|type|use|where|match|if|else|return|self|Self|mod|crate|as|in|ref|move|dyn|static|loop|while|unsafe|async|await",
  nerve: "interface|service|method|record|error|enum|effect|requires|idempotency|key|dry_run|errors|tier|Option|page",
};
/** Comments, strings, numbers and keywords. Enough to read by, and it never changes the text. */
export function paint(code: string, lang: string) {
  const kind = /^(rust|rs)$/.test(lang) ? "rust" : lang;
  const comment = /^(rust|nerve|jsonc)$/.test(kind) ? "//[^\\n]*" : /^(sh|bash|toml|yaml|python|py)$/.test(kind) ? "#[^\\n]*" : "(?!)";
  if (!kind || /^(text|txt|ebnf)$/.test(kind)) return escape(code);
  const words = KEYWORDS[kind];
  const re = new RegExp(`(${comment})|("(?:\\\\.|[^"\\\\\\n])*")|(\\b\\d[\\d_.]*(?:e-?\\d+)?\\b)${words ? `|\\b(${words})\\b` : ""}`, "g");
  let out = "";
  let last = 0;
  for (const m of code.matchAll(re)) {
    out += escape(code.slice(last, m.index));
    out += `<span class="tk-${m[1] ? "c" : m[2] ? "s" : m[3] ? "n" : "k"}">${escape(m[0])}</span>`;
    last = m.index + m[0].length;
  }
  return out + escape(code.slice(last));
}
rules.fence = rules.code_block = (ts, i) => {
  const t = ts[i]!;
  const lang = (t.info ?? "").trim().split(/\s+/)[0] ?? "";
  return `<div class="code wide"><button type="button" class="copy" data-pagefind-ignore hidden>Copy</button><pre tabindex="0"><code>${paint(t.content, lang)}</code></pre></div>\n`;
};

export function render(entry: Entry) {
  const used = new Set<string>();
  const html = md.renderer.render(entry.body, md.options, { entry, used } satisfies Env);
  return { html, used };
}
