/** Builds the site into out/. `--index` also builds the search index. */
import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { basename, dirname, join, resolve, sep } from "node:path";
import { alt, cardOf, cards } from "./cards";
import { calls } from "./facts";
import { home, homeNav } from "./home";
import { origin, shell, type Shell } from "./layout";
import { bytes, definitions, entries, render, version } from "./plan";
import { library, missing, reader, readerDock, search } from "./reader";

const root = resolve(import.meta.dir, "..");
// This directory holds nothing but the build. Pagefind needs it clean.
const out = join(root, "out");
rmSync(out, { recursive: true, force: true });

function emit(path: string, data: string | Uint8Array) {
  const dest = resolve(out, path.replace(/^\/+/, ""));
  if (dest !== out && !dest.startsWith(out + sep)) throw Error(`Refusing to emit outside out/: ${path}`);
  mkdirSync(dirname(dest), { recursive: true });
  writeFileSync(dest, data);
}
const hash = (data: string | Uint8Array) => Bun.hash(data).toString(16).padStart(16, "0").slice(0, 10);
const versions = new Map<string, string>();
/** A static file's address, with its content hash so that a deploy never mixes two versions. */
function asset(file: string) {
  if (!versions.has(file)) versions.set(file, `${file}?v=${hash(readFileSync(join(root, "static", file)))}`);
  return versions.get(file)!;
}

/* ---------- The engine ---------- */
const wasmFile = join(root, "engine/fos-web.wasm");
if (!existsSync(wasmFile)) throw Error("The engine is not built: run `bun run engine` first.");
const wasm = readFileSync(wasmFile);
const engine = `/assets/engine-${hash(wasm)}.wasm`;
emit(engine, wasm);

/* ---------- The machine and its disks ---------- */
/** Puts a file under /assets/ with its hash in its name, and gives its address. */
function keep(file: string, ext: string) {
  const data = readFileSync(join(root, file));
  const path = `/assets/${basename(file).split(".")[0]}-${hash(data)}.${ext}`;
  emit(path, data);
  return path;
}
const runner = await Bun.build({ entrypoints: [join(root, "src/client/guest-worker.ts")], target: "browser", format: "esm", minify: true });
if (!runner.success) throw new AggregateError(runner.logs, "The machine's worker did not bundle");
const runnerCode = await runner.outputs[0]!.text();
const worker = `/assets/guest-worker-${hash(runnerCode)}.js`;
emit(worker, runnerCode);
const machine = {
  wasm: keep("engine/fos-guest.wasm", "wasm"),
  worker,
  quakes: keep("data/quakes.csv", "csv"),
  disks: Object.fromEntries(
    ["console", "sqlite", "lua", "lab"].map((name) => [
      name,
      { ...JSON.parse(readFileSync(join(root, `engine/disks/${name}.json`), "utf8")), url: keep(`engine/disks/${name}.img.gz`, "bin") },
    ]),
  ),
  calls: Object.fromEntries(calls.filter((c) => c.arm !== null).map((c) => [c.arm, c.name])),
};

/* ---------- Scripts ---------- */
// Each module in src/figures/ runs the figure of the same name and loads when that figure comes near.
const figureDir = join(root, "src/figures");
const names = readdirSync(figureDir)
  .filter((f) => f.endsWith(".ts") && f !== "lib.ts")
  .map((f) => f.slice(0, -3))
  .sort();
const figures = `export const figures = {\n${names
  .map((n) => `  ${JSON.stringify(n)}: () => import(${JSON.stringify(join(figureDir, `${n}.ts`))}),`)
  .join("\n")}\n};\n`;
const bundle = await Bun.build({
  plugins: [
    {
      name: "figures",
      setup(b) {
        b.onResolve({ filter: /^virtual:figures$/ }, () => ({ path: "virtual:figures", namespace: "figures" }));
        b.onLoad({ filter: /.*/, namespace: "figures" }, () => ({ contents: figures, loader: "js" }));
      },
    },
  ],
  entrypoints: [join(root, "src/client/home.ts")],
  target: "browser",
  format: "esm",
  splitting: true,
  minify: true,
  naming: { entry: "[name]-[hash].[ext]", chunk: "[name]-[hash].[ext]" },
});
if (!bundle.success) throw new AggregateError(bundle.logs, "The figures did not bundle");
let client = "";
for (const file of bundle.outputs) {
  const path = `/assets/${file.path.replace(/^\.?\//, "")}`;
  if (file.kind === "entry-point") client = path;
  emit(path, new Uint8Array(await file.arrayBuffer()));
}

/* ---------- Pages ---------- */
/** A page's share card, drawn by `bun run share`. */
function share(id: string): Shell["share"] {
  const card = cards.find((c) => c.id === id)!;
  const file = (name: string) => {
    const path = `/media/share/${name}.jpg`;
    return existsSync(join(root, path)) ? `${path}?v=${hash(readFileSync(join(root, path)))}` : undefined;
  };
  // The check fails on a card without a hash, and says how to draw it.
  return { src: file(id) ?? `/media/share/${id}.jpg`, wide: file(`${id}-wide`), alt: alt(card) };
}
/** A picture drawn by `bun run art`. */
function still(name: string) {
  const file = `/media/art/${name}.webp`;
  return `${file}?v=${hash(readFileSync(join(root, file)))}`;
}
const page = (o: Omit<Shell, "version">) => emit(`${o.path}index.html`, shell({ ...o, version: asset }));
// The class is set before the first paint, so that content waits for its entrance only where scripts run.
const js = `<script>document.documentElement.classList.add("js")</script>`;
page({
  path: "/",
  share: share("home"),
  title: "FrankenOS · Let AI agents run unattended",
  body: `${home(still)}<script type="application/json" id="machine-manifest">${JSON.stringify(machine).replaceAll("<", "\\u003c")}</script>`,
  nav: homeNav,
  head: `${js}<meta name="fos-engine" content="${engine}"><link rel="stylesheet" href="${asset("/home.css")}"><link rel="modulepreload" href="${client}"><script type="module" src="${client}" onerror="document.documentElement.classList.remove('js')"></script>`,
});
for (const entry of entries) {
  const { html, used } = render(entry);
  const cards: Record<string, [string, string]> = {};
  for (const id of used) {
    const d = definitions.get(id)!;
    cards[id] = [d.entry.label, d.text];
  }
  emit(`${entry.url}definitions.json`, JSON.stringify(cards));
  page({
    path: entry.url,
    share: share(`plan-${entry.id}`),
    title: `${entry.label} · ${entry.title}`,
    description: cardOf(entry).line,
    body: reader(entry, html),
    dock: readerDock(entry),
    head: js,
    solid: true,
  });
}
page({ path: "/plan/", share: share("plan"), title: "The plan", description: "The full design of FrankenOS: kernel, Linux compatibility, storage, security, agents, verification and the gates to version 1.0.", body: library(still("stack")), head: js, solid: true });
page({ path: "/search/", share: share("plan"), title: "Search the plan", body: search, head: js, solid: true });
emit("404.html", shell({ path: "/404/", share: share("home"), title: "Page not found", body: missing, head: js, solid: true, version: asset }));

/* ---------- Files ---------- */
emit("plan.md", bytes);
// What the search palette can jump to without reading the index.
const NUMBERED = /^(\d+(?:\.\d+)+|[A-F]\.\d+(?:\.\d+)*)\.?\s+(.+)$/;
const jumps = entries.flatMap((e) => [
  [e.label, e.title, e.url],
  ...e.sub.flatMap((s) => {
    const m = s.title.match(NUMBERED);
    return m ? [[/^\d/.test(m[1]!) ? `§${m[1]}` : m[1]!, m[2]!, `${e.url}#${s.id}`]] : [];
  }),
]);
emit("jump.json", JSON.stringify({ sections: jumps, ids: Object.fromEntries([...definitions].map(([id, d]) => [id, d.href])) }));
cpSync(join(root, "static"), out, { recursive: true });
if (existsSync(join(root, "media"))) cpSync(join(root, "media"), join(out, "media"), { recursive: true });
for (const [font, pkg, file] of [
  ["inter-latin", "inter", "inter-latin-opsz-normal"],
  ["mono-latin", "jetbrains-mono", "jetbrains-mono-latin-wght-normal"],
] as const) {
  const dir = join(root, "node_modules/@fontsource-variable", pkg);
  emit(`fonts/${font}.woff2`, readFileSync(join(dir, "files", `${file}.woff2`)));
  emit(`fonts/${pkg}-license.txt`, readFileSync(join(dir, "LICENSE")));
}
emit(
  "sitemap.xml",
  `<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${["/", "/plan/", ...entries.map((e) => e.url)]
    .map((p) => `<url><loc>${origin}${p}</loc></url>`)
    .join("")}</urlset>`,
);
emit("robots.txt", `User-agent: *\nAllow: /\nSitemap: ${origin}/sitemap.xml\n`);
emit(
  "_headers",
  `/*
  X-Content-Type-Options: nosniff
  Referrer-Policy: strict-origin-when-cross-origin
/assets/*
  Cache-Control: public, max-age=31536000, immutable
/fonts/*
  Cache-Control: public, max-age=31536000, immutable
`,
);
console.log(`Built the plan of ${version}: ${entries.length} sections, ${definitions.size} linked identifiers, engine ${wasm.length} bytes.`);
if (process.argv.includes("--index")) await Bun.$`bunx pagefind --site ${out} --quiet`;
