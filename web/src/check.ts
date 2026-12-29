/** Checks the built site: every internal link and anchor, the share cards, the search index, the plan. */
import assert from "node:assert/strict";
import { readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { origin } from "./layout";
import { planFile } from "./plan";
import { resolveFileIn } from "./serve";

const root = resolve(import.meta.dir, "..");
const out = join(root, "out");
assert(
  readFileSync(join(root, "..", planFile)).equals(readFileSync(join(out, "plan.md"))),
  "The Markdown download differs from the source.",
);

const pages = new Map<string, { links: Set<string>; ids: Set<string> }>();
let indexed = 0;
let coloured = 0;
for (const path of new Bun.Glob("**/*.html").scanSync({ cwd: out })) {
  const url = "/" + path.replace(/index\.html$/, "");
  const links = new Set<string>();
  const ids = new Set<string>();
  const meta = new Map<string, string>();
  let titles = 0;
  const blocks: { text: string; colours: number }[] = [];
  await new HTMLRewriter()
    .on("pre", {
      element() {
        blocks.push({ text: "", colours: 0 });
      },
      text(part) {
        blocks.at(-1)!.text += part.text;
      },
    })
    .on("pre span", {
      element(el) {
        if (/^tk-[a-z]$/.test(el.getAttribute("class") ?? "")) blocks.at(-1)!.colours++;
      },
    })
    .on("[id]", {
      element(el) {
        const id = el.getAttribute("id")!;
        assert(!ids.has(id), `${url} repeats #${id}`);
        ids.add(id);
      },
    })
    .on("[href], [src]", {
      element(el) {
        links.add((el.getAttribute("href") ?? el.getAttribute("src"))!);
      },
    })
    .on("meta[property], meta[name]", {
      element(el) {
        meta.set((el.getAttribute("property") ?? el.getAttribute("name"))!, el.getAttribute("content") ?? "");
      },
    })
    .on("h1", {
      element() {
        titles++;
      },
    })
    .on("[data-pagefind-body]", {
      element() {
        indexed++;
      },
    })
    .transform(new Response(Bun.file(join(out, path))))
    .text();
  assert.equal(titles, 1, `${url} needs one document title.`);
  // The empty ones are filled, in colour, by the scripts of their figures.
  for (const b of blocks.filter((b) => b.text.trim())) {
    assert(b.colours, `${url} shows code without colour: ${b.text.trim().slice(0, 60)}`);
    coloured++;
  }
  for (const key of ["og:image", "twitter:image"]) {
    const card = meta.get(key) ?? "";
    assert(card.startsWith(`${origin}/media/share/`) && /\?v=\w+$/.test(card), `${url} has no ${key}. Run \`bun run share\`.`);
    const cardFile = resolveFileIn(out, new URL(card).pathname, false);
    assert(cardFile && statSync(cardFile).size > 20_000, `${card} is too small to be a card.`);
  }
  pages.set(url, { links, ids });
}

let checked = 0;
for (const [from, { links }] of pages)
  for (const link of links) {
    const to = new URL(link, origin + from);
    // The canonical on 404.html names the error route, which returns this same page.
    if (to.origin !== origin || (from === "/404.html" && to.pathname === "/404/")) continue;
    const found = pages.get(to.pathname);
    if (!found) assert(resolveFileIn(out, to.pathname, false), `${from} links to missing ${to.href}`);
    else if (to.hash) {
      let hash: string;
      try {
        hash = decodeURIComponent(to.hash.slice(1));
      } catch {
        assert.fail(`${from} has malformed anchor in ${to.href}`);
      }
      assert(found.ids.has(hash), `${from} links to missing ${to.href}`);
    }
    checked++;
  }
const search = JSON.parse(readFileSync(join(out, "pagefind/pagefind-entry.json"), "utf8"));
assert.equal(search.languages.en.page_count, indexed, "Search missed some sections.");
assert(coloured > 10, `Only ${coloured} blocks of code were found.`);
console.log(`Checked ${pages.size} pages, ${checked} internal links, ${indexed} searchable sections and ${coloured} blocks of code.`);
