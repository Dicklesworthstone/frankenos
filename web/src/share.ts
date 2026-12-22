/**
 * Draws the share cards of src/cards.ts in Chrome: media/share/<id>.jpg (1200x630), and for the home page
 * and the plan also <id>-wide.jpg (1200x600, the shape X shows).
 *
 *   bun run share            # every card
 *   bun run share home 22    # some of them, by section
 *
 * Build again afterwards: the pages link to a card by the hash of its contents.
 */
import { mkdirSync, statSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { camera, launch } from "./art";
import { cards, type Card } from "./cards";
import { escape, mark } from "./layout";
import { title } from "./parts";

const root = resolve(import.meta.dir, "..");
const into = join(root, "media/share");
mkdirSync(into, { recursive: true });
const font = async (name: string) => {
  const file = Bun.file(join(root, "node_modules/@fontsource-variable", name));
  return `url(data:font/woff2;base64,${Buffer.from(await file.arrayBuffer()).toString("base64")})`;
};
const sans = await font("inter/files/inter-latin-opsz-normal.woff2");
const mono = await font("jetbrains-mono/files/jetbrains-mono-latin-wght-normal.woff2");
/** The colors of the ten chapters, as one seam along the bottom. */
const SEAM = ["#ff6f52", "#ffa05c", "#c79bff", "#f4c25b", "#74e0c8", "#5fd39a", "#a9b4ff", "#6cc8f7", "#c8ea6a", "#ff8fa8"];
const STITCHES = 60;
const seam = Array.from({ length: STITCHES }, (_, i) => `<path d="m${i * 20 + 7} 15 6-12" stroke="${SEAM[Math.floor((i / STITCHES) * SEAM.length)]}"/>`).join("");

/** Wide objects stand further off and further right, clear of the words. */
const PLACE: Partial<Record<Card["thing"], [x: number, closer: number]>> = { fan: [0.57, 0.8], chain: [0.49, 0.8], twins: [0.55, 0.86], gates: [0.52, 0.94] };

const html = (c: Card, art: string) => `<!doctype html><html><head><meta charset="utf-8"><style>
@font-face{font-family:Inter;src:${sans};font-weight:100 900}
@font-face{font-family:Mono;src:${mono};font-weight:100 800}
*{box-sizing:border-box;margin:0;padding:0}
body{--tone:${c.hue};position:relative;isolation:isolate;width:1200px;height:100vh;overflow:hidden;background:#0b090a;font-family:Inter;font-optical-sizing:auto;color:#fff;-webkit-font-smoothing:antialiased}
.wash,.veil,.art{position:absolute;inset:0;width:100%;height:100%}
.wash{background:radial-gradient(720px 520px at 74% 48%,color-mix(in srgb,var(--tone) 21%,transparent),transparent 72%)}
.art{object-fit:cover;mix-blend-mode:screen}
.veil{background:linear-gradient(90deg,rgb(11 9 10 / .9) 18%,rgb(11 9 10 / .55) 44%,transparent 60%),linear-gradient(0deg,rgb(11 9 10 / .8),transparent 16%)}
.proof{position:absolute;right:52px;bottom:52px;width:452px;padding:19px 24px 20px;border:1.5px solid rgb(255 232 214 / .2);border-radius:20px;background:rgb(16 12 13 / .97);box-shadow:0 24px 60px rgb(0 0 0 / .6);font:500 25px/1.3 Mono;letter-spacing:-.02em}
.proof div{display:flex;justify-content:space-between}
.proof b{font-weight:650;color:#ff6f52}
.proof small{display:flex;align-items:center;gap:10px;margin-top:7px;font:500 20px/1.3 Inter;letter-spacing:-.005em;color:#74e0c8}
.proof small::before{content:"";width:11px;height:12px;background:currentColor;clip-path:polygon(50% 0,100% 25%,100% 75%,50% 100%,0 75%,0 25%)}
.copy{position:absolute;left:64px;top:52px;bottom:62px;width:606px;display:flex;flex-direction:column}
.brand{display:flex;align-items:center;gap:15px;font-weight:800;font-size:30px;letter-spacing:-.035em}
.mark{width:44px;height:44px}.mark .outer,.mark .stitch{fill:none;stroke:#ff6f52;stroke-width:2.4;stroke-linecap:round}.mark .stitch{stroke-width:1.7}.mark .inner{fill:#74e0c8}
.tag{margin-left:8px;padding:7px 15px 8px;border:1.5px solid color-mix(in srgb,var(--tone) 60%,transparent);border-radius:99px;background:color-mix(in srgb,var(--tone) 13%,transparent);font:600 20px/1 Mono;letter-spacing:0;color:var(--tone)}
.main{margin:auto 0}
.eyebrow{display:flex;align-items:center;gap:13px;margin-bottom:20px;font:500 18px/1.2 Mono;letter-spacing:.11em;text-transform:uppercase;color:#d8cfc5}
.eyebrow i{width:13px;height:14px;background:var(--tone);clip-path:polygon(50% 0,100% 25%,100% 75%,50% 100%,0 75%,0 25%)}
h1{font-weight:850;line-height:.95;letter-spacing:-.055em;text-wrap:balance}
h1 em{font-style:normal;color:transparent;background:linear-gradient(96deg,var(--tone) 10%,oklch(from var(--tone) calc(l + .06) c calc(h + 42)) 95%);background-clip:text;padding:0 .06em .12em 0;margin:0 -.06em -.12em 0;-webkit-box-decoration-break:clone;box-decoration-break:clone}
p{max-width:540px;margin-top:24px;font-size:27px;line-height:1.36;letter-spacing:-.012em;color:#ded6cc;text-wrap:pretty}
.foot{display:flex;align-items:center;gap:18px;font:500 20px/1 Mono;color:#a89f96}
.foot b{font-weight:600;color:#fff}
.foot i{width:1.5px;height:18px;background:rgb(255 232 214 / .3)}
.tick{position:absolute;width:24px;height:24px;border:solid color-mix(in srgb,var(--tone) 75%,transparent);border-width:2px 0 0 2px}
.seam{position:absolute;left:0;bottom:8px;width:1200px;height:18px;fill:none;stroke-width:3.4;stroke-linecap:round}
</style></head><body><div class="wash"></div><img class="art" src="${art}" alt=""><div class="veil"></div>
<i class="tick" style="left:24px;top:24px"></i><i class="tick" style="right:24px;top:24px;transform:scaleX(-1)"></i>
<div class="copy"><div class="brand">${mark}FrankenOS${c.tag ? `<span class="tag">${escape(c.tag)}</span>` : ""}</div><div class="main"><div class="eyebrow"><i></i>${escape(c.eyebrow)}</div><h1>${title(c.title)}</h1><p>${escape(c.line)}</p></div><div class="foot"><b>franken-os.com</b><i></i>${escape(c.foot)}</div></div>${c.proof ? `<div class="proof"><div><span>${escape(c.proof[0])}</span><b>${escape(c.proof[1])}</b></div><small>${escape(c.proof[2])}</small></div>` : ""}<svg class="seam" viewBox="0 0 1200 18">${seam}</svg></body></html>`;

const asked = process.argv.slice(2);
const chosen = cards.filter((c) => !asked.length || asked.includes(c.id) || asked.includes(c.id.replace(/^plan-/, "")));
if (!chosen.length) throw Error(`There is no card called ${asked.join(" or ")}.`);
const browser = await launch();
try {
  const { shoot, machine } = await camera(browser);
  const easel = await browser.newPage({ viewport: { width: 1200, height: 630 } });
  for (const c of chosen) {
    const [x, closer] = PLACE[c.thing] ?? [0.48, 1];
    for (const [suffix, height] of [["", 630], ["-wide", 600]] as const) {
      if (suffix && c.id.startsWith("plan-")) continue;
      const frame = { w: 2400, h: height * 2 };
      const art =
        c.thing === "machine"
          ? await machine({ ...frame, view: { at: c.proof ? [0.5, -0.07] : [0.5, 0.01], away: c.proof ? 25.5 : 27 }, sway: Math.asin(c.turn[0]) * 9000 })
          : await shoot({ ...frame, thing: c.thing, hue: c.hue, turn: [c.turn[0], c.turn[1], c.turn[2] * closer], at: [x, 0.02] });
      await easel.setViewportSize({ width: 1200, height });
      await easel.setContent(html(c, art), { waitUntil: "load" });
      await easel.evaluate(async () => {
        await document.fonts.ready;
        // As large as fits in the column, on three lines at most.
        const h1 = document.querySelector("h1")!;
        const main = document.querySelector(".main")!;
        const room = main.parentElement!.clientHeight - 44 - 20 - 56;
        for (let size = 104; size > 48; size -= 2) {
          h1.style.fontSize = `${size}px`;
          if (h1.scrollWidth <= h1.clientWidth && h1.clientHeight <= size * 0.95 * 3 + 4 && main.clientHeight <= room) break;
        }
      });
      const path = join(into, `${c.id}${suffix}.jpg`);
      writeFileSync(path, await easel.screenshot({ type: "jpeg", quality: 86 }));
      console.log(`${c.id}${suffix}.jpg ${Math.round(statSync(path).size / 1024)} KB`);
    }
  }
} finally {
  await browser.close();
}
