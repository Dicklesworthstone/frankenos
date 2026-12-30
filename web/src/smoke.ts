/**
 * Uses the site the way a visitor would, in Chrome, on a desktop and on a phone.
 *
 *   bun run smoke                       the build in out/
 *   bun run smoke https://franken-os.com  the live site
 *   bun run smoke rig lab               some of the checks
 */
import assert from "node:assert/strict";
import { chromium, type Browser, type Page } from "playwright-core";
import { gpu } from "./art";
import { serve } from "./serve";

const asked = process.argv.slice(2);
const live = asked[0]?.startsWith("http") ? asked.shift() : undefined;
let server: ReturnType<typeof serve> | undefined;
let base = "";
let browser!: Browser;
const problems: string[] = [];

async function visit(path: string, phone = false, from = browser, allow404 = false) {
  const context = await from.newContext(
    phone
      ? { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true, deviceScaleFactor: 2 }
      : { viewport: { width: 1440, height: 900 } },
  );
  const page = await context.newPage();
  page.setDefaultTimeout(15_000);
  page.on("pageerror", (e) => problems.push(`${path}: ${e.message}`));
  page.on(
    "console",
    (m) =>
      m.type() === "error" &&
      !/WebGL context/.test(m.text()) &&
      !(allow404 && /\b404\b/.test(m.text())) &&
      problems.push(`${path}: ${m.text()}`),
  );
  await page.goto(base + path);
  return page;
}
const text = (page: Page, selector: string) => page.locator(selector).first().innerText();
/** Scrolls to a figure and waits until it runs. */
async function figure(page: Page, name: string) {
  const root = page.locator(`[data-fig="${name}"]`);
  await root.scrollIntoViewIfNeeded();
  await page.waitForSelector(`[data-fig="${name}"][data-ready]`);
  return root;
}
const until = (page: Page, selector: string, pattern: RegExp) =>
  page.waitForFunction(([s, p]) => new RegExp(p!).test(document.querySelector(s!)?.textContent ?? ""), [selector, pattern.source]);

/** Takes the graphics card away from a figure's scene and gives it back, as a browser does to a page put aside. */
async function blackout(page: Page, name: string, gone: string, back: string) {
  const card = await page
    .locator(`[data-fig="${name}"] canvas`)
    .evaluateHandle((c: HTMLCanvasElement) => c.getContext("webgl2")!.getExtension("WEBGL_lose_context")!);
  await card.evaluate((c) => c.loseContext());
  await page.waitForSelector(gone, { state: "attached" });
  await card.evaluate((c) => c.restoreContext());
  await page.waitForSelector(back, { state: "attached" });
}

const checks: Record<string, () => Promise<void>> = {
  async machine() {
    const page = await visit("/");
    await page.waitForSelector('[data-fig="machine"][data-ready]');
    const console = page.locator(".console");
    /** Free, reserved and spent units always make up the whole budget. */
    const budget = async () => {
      const parts = await page.locator(".budget-key [data-n]").allInnerTexts();
      assert.equal(parts.reduce((n, s) => n + Number(s), 0), 256);
      return parts.map(Number) as [free: number, held: number, spent: number];
    };
    await page.waitForSelector(".hero[data-live]");
    await console.locator('[data-do="pause"]').click();
    await page.waitForTimeout(1500);
    const paused = await text(page, "[data-log]");
    await page.waitForTimeout(1500);
    assert.equal(await text(page, "[data-log]"), paused, "It went on after Pause.");
    await budget();
    await console.locator('[data-do="over"]').click();
    await page.waitForSelector("[data-log] .bad");
    const tag = page.locator('.agent-tag[data-state="live"]').first();
    const name = await tag.locator("b").innerText();
    await tag.press("Enter");
    await until(page, ".console [data-say]", new RegExp(`Stopping ${name}`));
    await page.waitForSelector('[data-do="stale"]:not([disabled])');
    await console.locator('[data-do="stop"]').click();
    await page.waitForFunction(() => !document.querySelector('.agent-tag:not([data-state="empty"])'), undefined, { timeout: 40_000 });
    await console.locator('[data-do="stale"]').click();
    await until(page, "[data-log]", /Stale/);
    assert.equal((await budget())[1], 0, "Something is still reserved.");
    await blackout(page, "machine", ".hero:not([data-live])", ".hero[data-live]");
  },
  async still() {
    // Without WebGL the picture stays and the kernel still runs.
    const plain = await chromium.launch({ ...chrome, args: ["--disable-gpu", "--disable-3d-apis"] });
    try {
      const page = await visit("/", false, plain);
      await page.waitForSelector('[data-fig="machine"][data-ready]');
      assert.equal(await page.locator(".hero[data-live]").count(), 0);
      assert.ok(await page.locator(".stage img").evaluate((i: HTMLImageElement) => i.complete && i.naturalWidth > 0));
      const before = await text(page, "[data-log]");
      await page.waitForFunction((s) => document.querySelector<HTMLElement>("[data-log]")!.innerText !== s, before);
    } finally {
      await plain.close();
    }
  },
  async reach() {
    const page = await visit("/");
    const f = await figure(page, "reach");
    const open = f.locator('[data-n="open"]');
    assert.equal(await open.innerText(), "12");
    await f.locator('[data-v="fos"]').click();
    assert.equal(await open.innerText(), "0");
    await f.locator('td[data-col="box"]').first().click();
    assert.match(await f.locator("[data-say]").innerText(), /^SSH keys: up to you/);
    assert.equal(await f.locator('[data-v="box"]').getAttribute("aria-pressed"), "true");
  },
  async design() {
    const page = await visit("/");
    const l = await figure(page, "layers");
    await l.locator('[data-layer="nucleus"]').click();
    assert.equal(await l.locator(".layer:visible h4").innerText(), "Nucleus");
    const f = await figure(page, "life");
    await f.locator('[data-v="stop"]').click();
    assert.equal(await f.locator("[data-trip]:visible").count(), 1);
    // It plays by itself when it is first reached, and stops when asked.
    await f.locator('[data-now]').waitFor();
    await f.locator('[data-do="play"]').click();
    assert.equal(await f.locator("[data-now]").count(), 0);
  },
  async regions() {
    const page = await visit("/", true);
    const f = await figure(page, "regions");
    const left = async (node: number) => Number(await f.locator(`[data-node="${node}"] [data-free]`).innerText());
    const [machine, swarm] = [await left(0), await left(1)];
    await f.locator('[data-node="1"]').click();
    await until(page, '[data-fig="regions"] [data-say]', /^swarm is closed, with the 5 regions inside it/);
    assert.equal(await f.locator('[data-state="closed"].leaf').count(), 6);
    assert.ok((await left(0)) > machine + swarm, "The helpers' budget didn't come back.");
    await f.locator('[data-do="reset"]').click();
    await page.waitForFunction(() => !document.querySelector('.leaf[data-state="closed"]'));
  },
  async map() {
    const page = await visit("/", true);
    const f = await figure(page, "map");
    const count = Number((await f.locator(".k-unsafe b").innerText()).replace(/\D/g, ""));
    assert.equal(await f.locator("[data-site]").count(), count);
    await f.locator('[data-do="one"]').click();
    assert.match(await f.locator("[data-say] code").innerText(), /\.rs/);
  },
  async why() {
    for (const phone of [false, true]) {
      const page = await visit("/", phone);
      await figure(page, "why");
      const items = page.locator(".why-item button");
      await items.nth(6).click();
      assert.equal(await page.locator(".why-panel:visible").count(), 1);
      assert.equal(await items.nth(6).getAttribute("aria-expanded"), "true");
    }
  },
  async secrets() {
    const page = await visit("/");
    const f = await figure(page, "secrets");
    await f.locator('[data-read="repo"]').click();
    await until(page, '[data-send="web"] .verdict', /closed/);
    assert.equal(await text(page, '[data-send="staging"] .verdict'), "open");
    await f.locator('[data-send="web"]').click();
    assert.match(await text(page, ".flow-foot [data-say]"), /^Refused/);
    await f.locator('[data-do="attack"]').click();
    await until(page, ".flow-foot [data-say]", /^Refused.*private code/);
  },
  async approvals() {
    const page = await visit("/", true);
    const f = await figure(page, "approvals");
    const log = f.locator("[data-log] li");
    await until(page, '[data-fig="approvals"] [data-log]', /No grant or approval covers main/);
    await f.locator('[data-play="swap"]').click();
    await until(page, '[data-fig="approvals"] [data-log]', /Pushed.*Refused.*You approved/s);
    assert.equal(await log.count(), 3);
    await f.locator('[data-play="lost"]').click();
    await until(page, '[data-fig="approvals"] [data-log]', /Not sent again.*Unknown/s);
    assert.equal(await text(page, '[data-of="arrived"]'), "1");
    await f.locator("[data-look]").click();
    await until(page, '[data-fig="approvals"] [data-log]', /Looked up/);
    await f.locator('[data-play="audit"]').click();
    await until(page, '[data-fig="approvals"] [data-log]', /losing records, nothing/);
    // The log recovers, and the same push goes out.
    await f.locator('[data-do="push"]').click();
    await until(page, '[data-fig="approvals"] [data-log]', /Pushed/);
  },
  async stopping() {
    const page = await visit("/");
    const f = await figure(page, "stopping");
    const slider = f.locator('input[type="range"]');
    for (let at = 0; at <= 8; at++) {
      await slider.fill(String(at));
      await page.waitForFunction((n) => [...document.querySelectorAll("[data-track] li")].findIndex((x) => x.classList.contains("cut")) === n, at);
      const spent = Number.parseInt(await text(page, '[data-of="spent"]'));
      assert.equal(spent + Number.parseInt(await text(page, '[data-of="back"]')), 24);
      assert.equal(await text(page, '[data-of="stale"]'), "refused as stale");
    }
  },
  async calls() {
    const page = await visit("/");
    const f = await figure(page, "calls");
    await f.locator("input").fill("futex");
    assert.match(await text(page, ".calls-top [data-say]"), /^futex/);
    await f.locator("input").fill("");
    await f.locator(".cells .no").first().hover();
    assert.match(await text(page, ".calls-top [data-say]"), /refused by design/);
  },
  async rig() {
    for (const phone of [false, true]) {
      const page = await visit("/", phone);
      assert.equal(await page.evaluate(() => crossOriginIsolated), true, "Typing needs an isolated page.");
      const f = await figure(page, "rig");
      const screen = '[data-fig="rig"] [data-screen]';
      await until(page, screen, /Great Chilean Earthquake/);
      const ask = async (line: string, answer: RegExp) => {
        await page.waitForSelector('[data-fig="rig"] form:not([data-busy])');
        await f.locator("form input").fill(line);
        await f.locator("form input").press("Enter");
        await until(page, screen, answer);
      };
      await ask("SELECT 'typed '||(6*7);", /typed 42/);
      await f.locator('[data-v="console"]').click();
      await until(page, screen, /reply/);
      await ask("save plan friday", /plan/);
      await ask("reboot", /reboot jobs=/);
      await ask("cat plan", /cat plan\s+[^]*friday/);
      await until(page, '[data-fig="rig"] [data-meter="records"]', /^[1-9]/);
      await blackout(page, "rig", '.rig-view[style*="hidden"]', '.rig-view:not([style*="hidden"])');
      await page.context().close();
    }
  },
  async lab() {
    const page = await visit("/");
    const f = await figure(page, "lab");
    const verdict = '[data-fig="lab"] [data-verdict]';
    await until(page, verdict, /The key stayed in/);
    await f.locator('[data-do="rule"]').click();
    await until(page, verdict, /The key is gone/);
    for (const [id, says] of [["child", /stayed in/], ["home", /One server/], ["code", /Never ran/], ["flood", /Out of budget/], ["break", /No way in/]] as const) {
      await f.locator(`[data-attack="${id}"]`).click();
      await until(page, verdict, says);
    }
    await f.locator("textarea").fill('print("mine")');
    await f.locator('[data-do="run"]').click();
    await until(page, verdict, /Nothing to stop/);
    assert.equal(await f.locator("[data-says]").innerText(), "mine");
    // A program that never ends gives way to the next one. Left alone, it is switched off.
    const endless = async () => {
      await f.locator("textarea").fill("while true do end");
      await f.locator('[data-do="run"]').click();
      await page.waitForSelector('[data-fig="lab"][data-running]');
    };
    await endless();
    await f.locator('[data-attack="child"]').click();
    await until(page, verdict, /The key stayed in/);
    await endless();
    await until(page, verdict, /Still at it/);
    assert.ok(page.workers().length < 3, `${page.workers().length} machines are still on.`);
  },
  async ways() {
    const page = await visit("/", true);
    const f = await figure(page, "ways");
    await until(page, '[data-fig="ways"] [data-say]', /never reached the network/);
    assert.equal(await f.locator('[data-of="held"]').innerText(), String(await f.locator("[data-way]").count()));
    assert.equal(await f.locator('[data-of="out"]').innerText(), "0");
    // Starting Lua alone takes half a million instructions, so a smaller sum has left some out.
    const ran = Number((await text(page, '[data-fig="ways"] [data-say]')).match(/and ([\d,]+) instructions/)![1]!.replaceAll(",", ""));
    assert.ok(ran > 400_000 * (await f.locator("[data-way]").count()), `Only ${ran} instructions are counted.`);
    assert.ok(page.workers().length < 3, `${page.workers().length} machines are still on.`);
  },
  async flip() {
    const page = await visit("/");
    const f = await figure(page, "flip");
    const result = '[data-fig="flip"] [data-result]';
    await until(page, result, /Started/);
    await f.locator("[data-bytes] button").nth(40).click();
    await until(page, result, /Refused/);
    await f.locator('[data-do="mend"]').click();
    await until(page, result, /Started/);
  },
  async record() {
    const page = await visit("/", true);
    const c = await figure(page, "chain");
    await c.locator("input").nth(2).fill("service-9");
    await until(page, ".chain-foot [data-say]", /Record 3 was changed.*the 4 after it/);
    await c.locator('[data-do="reset"]').click();
    await until(page, ".chain-foot [data-say]", /All 7 hashes match/);
    await figure(page, "console");
    await until(page, '[data-fig="console"] [data-say]', /^6 of 6 hashes are identical/);
  },
  async tools() {
    const page = await visit("/");
    const f = await figure(page, "tools");
    await f.locator('[data-v="cli"]').click();
    assert.match(await text(page, ".nerve-out code"), /^fos lease acquire/);
    await f.locator('[data-do="break"]').click();
    await until(page, ".nerve-out code", /MissingEffectClass/);
    await f.locator('[data-do="reset"]').click();
    await until(page, ".nerve-out code", /^fos lease acquire/);
  },
  async code() {
    // Whatever is typed is painted at once, and the painted copy moves with the field.
    for (const phone of [false, true]) {
      const page = await visit("/", phone);
      const typed = `local x = "a" -- b\n`.repeat(60) + `print(${"1, ".repeat(80)}2)`;
      for (const name of ["lab", "tools", "rig"]) {
        const f = await figure(page, name);
        if (name === "rig") {
          await until(page, "[data-screen]", /0 to 360 degrees east/);
          await page.waitForSelector(".rig-term form:not([data-busy])");
        }
        const box = f.locator(".editor[data-painted]");
        const field = box.locator("textarea, input");
        const line = name === "rig" ? "SELECT mag FROM quakes WHERE place LIKE \u0027%a<b%\u0027 ".repeat(6) : typed;
        await field.fill(line);
        assert.equal(await box.locator(".ink").textContent(), line, `${name} shows another text than it holds.`);
        assert.ok((await box.locator(".ink [class^=tk-]").count()) > 5, `${name} is not coloured.`);
        /** How far the field has scrolled, once it and its colours agree on that. */
        const together = async () => {
          const scrolled = await page.waitForFunction((el) => {
            const field = el as HTMLInputElement;
            const m = new DOMMatrix(getComputedStyle(field.parentElement!.querySelector(".ink > span")!).transform);
            return Math.abs(field.scrollLeft + m.e) < 1 && Math.abs(field.scrollTop + m.f) < 1 && [field.scrollLeft, field.scrollTop];
          }, await field.elementHandle(), { timeout: 3000 }).catch(() => assert.fail(`${name} leaves its colours behind.`));
          return (await scrolled.jsonValue()) as number[];
        };
        await field.evaluate((el) => el.scrollTo(0, 0));
        assert.deepEqual(await together(), [0, 0]);
        await field.evaluate((el) => el.scrollTo(90, 200));
        assert.ok((await together())[0]! > 80, `${name} did not scroll.`);
        if (phone) continue;
        // With the pointer alone, and the keyboard elsewhere.
        await field.evaluate((el: HTMLElement) => (el.blur(), el.scrollTo(0, 0)));
        await field.hover();
        await page.mouse.wheel(70, 0);
        await page.waitForFunction((el) => (el as HTMLElement).scrollLeft > 50, await field.elementHandle());
        await together();
      }
      const plan = await visit("/plan/appendix-d/", phone);
      const blocks = await plan.locator(".code pre").evaluateAll((all) => all.map((el) => el.querySelectorAll("[class^=tk-]").length));
      assert.ok(blocks.length > 5 && blocks.every((n) => n > 5), `The colours of the plan: ${blocks}`);
      await page.context().close();
      await plan.context().close();
    }
    const page = await visit("/");
    const ways = await figure(page, "ways");
    assert.ok((await ways.locator(".way-code [class^=tk-]").count()) > 2);
    const tools = await figure(page, "tools");
    for (const v of ["mcp", "cli", "rust"]) {
      await tools.locator(`[data-v="${v}"]`).click();
      await page.waitForFunction(() => document.querySelectorAll(".nerve-out [class^=tk-]").length > 30);
    }
    await figure(page, "rig");
    await page.waitForSelector('[data-screen] .typed .tk-k');
    // Colours split a word into parts, and the search has to find it whole.
    const found = await page.evaluate(async () => {
      const search = await import(new URL("/pagefind/pagefind.js", location.href).href);
      return Promise.all(["idempotency_key", "LEASE_HELD", "rel_path"].map(async (q) => (await search.search(`"${q}"`)).results.length));
    });
    assert.ok(found.every((n) => n > 0), `The search found ${found}.`);
  },
  async proof() {
    const page = await visit("/");
    const f = await figure(page, "proof");
    await until(page, '[data-of="ops"]', /^64,000$/);
    assert.equal(await text(page, '[data-of="bad"]'), "0");
    await f.locator('[data-do="plant"]').click();
    await page.waitForFunction(() => document.querySelectorAll('[data-caught="true"]').length === 5);
  },
  async plan() {
    const page = await visit("/plan/");
    await page.locator("[data-filter] input").fill("undo");
    assert.ok((await page.locator(".card:visible").count()) < 44);
    await page.goto(`${base}/plan/22/`);
    await page.keyboard.press("/");
    await page.locator(".palette input").fill("session undo");
    await page.waitForFunction(() => document.querySelectorAll(".palette .hit").length > 3);
    await page.keyboard.press("Enter");
    await page.waitForURL(/\/plan\/.+/);
    const phone = await visit("/plan/7/", true);
    await phone.locator("[data-sheet]").click();
    await phone.waitForSelector(".sheet[open] a");
  },
  async renewal() {
    // A new version goes out while the page is open: a part it has yet to load is gone, and "/" is another page.
    const page = await visit("/", false, browser, true);
    await page.waitForSelector('[data-fig="machine"][data-ready]');
    await page.route("**/assets/proof-*.js", (r) => r.fulfill({ status: 404 }), { times: 1 });
    await page.route(`${base}/`, (r) => (r.request().resourceType() === "fetch" ? r.fulfill({ body: "another version" }) : r.continue()));
    await Promise.all([page.waitForEvent("load"), page.locator('[data-fig="proof"]').scrollIntoViewIfNeeded()]);
    await figure(page, "proof");
    assert.equal(await page.locator(".failed").count(), 0);
    // The same goes for what the figures fetch themselves: a disk, the kernel, the script that runs it.
    for (const file of ["sqlite-*.bin", "fos-guest-*.wasm", "guest-worker-*.js"]) {
      const old = await visit("/plan/", false, browser, true);
      await old.route(`**/assets/${file}`, (r) => r.fulfill({ status: 404 }), { times: 1 });
      await old.route(`${base}/`, (r) => (r.request().resourceType() === "fetch" ? r.fulfill({ body: "another version" }) : r.continue()));
      await old.goto(`${base}/#run`, { waitUntil: "commit" });
      await old
        .waitForFunction(() => (performance.getEntriesByType("navigation")[0] as PerformanceNavigationTiming | undefined)?.type === "reload")
        .catch(() => assert.fail(`The page stays without its ${file}.`));
      await figure(old, "rig");
      await until(old, '[data-fig="rig"] [data-screen]', /Great Chilean Earthquake/);
      await old.context().close();
    }
    // With no new version, the figure says that it didn't load, and the page stays.
    const other = await visit("/", false, browser, true);
    await other.route("**/assets/proof-*.js", (r) => r.fulfill({ status: 404 }));
    await other.locator('[data-fig="proof"]').scrollIntoViewIfNeeded();
    await other.waitForSelector('[data-fig="proof"] .failed');
    // Nor does the machine keep quiet about a script that is lost after it was there.
    await other.route("**/assets/guest-worker-*.js", (r) => (r.request().resourceType() === "fetch" ? r.continue() : r.fulfill({ status: 404 })));
    await other.goto(`${base}/plan/`);
    await other.goto(`${base}/#run`);
    await until(other, '[data-fig="rig"] [data-screen]', /The machine didn’t load/);
    problems.splice(0, problems.length, ...problems.filter((p) => !/Figure proof did not start|The machine didn’t load/.test(p)));
  },
  async pages() {
    const missing = await (await browser.newPage()).goto(`${base}/no-such-page/`);
    assert.equal(missing?.status(), 404);
    // Files are kept for a year. Their absence must not be.
    const hole = await fetch(`${base}/assets/no-such-file.js`, { headers: { "User-Agent": "frankenos-agent (+https://github.com/Dicklesworthstone/frankenos)" } });
    assert.equal(hole.status, 404);
    assert.doesNotMatch(hole.headers.get("cache-control") ?? "", /immutable/);
    // Nothing is wider than the screen it is on.
    for (const path of ["/", "/plan/", "/plan/14/", "/plan/appendix-d/", "/search/?q=ext4"])
      for (const phone of [false, true]) {
        const page = await visit(path, phone);
        await page.waitForTimeout(400);
        const [wide, room] = await page.evaluate(() => [document.documentElement.scrollWidth, document.documentElement.clientWidth]);
        assert.ok(wide! <= room!, `${path} is ${wide}px wide in ${room}px`);
        await page.context().close();
      }
    const menu = await visit("/", true);
    await menu.locator(".menu summary").click();
    await menu.locator('.menu a[href="#status"]').click();
    await menu.waitForFunction(() => Math.abs(document.querySelector("#status")!.getBoundingClientRect().top) < 200);
  },
};

const unknown = asked.filter((name) => !Object.hasOwn(checks, name));
if (unknown.length) {
  console.error(`Unknown smoke check(s): ${unknown.join(", ")}. Available: ${Object.keys(checks).join(", ")}`);
  process.exit(2);
}

const chrome = process.env.CHROME ? { executablePath: process.env.CHROME } : { channel: "chrome" };
server = live ? undefined : serve();
base = (live ?? `http://127.0.0.1:${server!.port}`).replace(/\/$/, "");
browser = await chromium.launch({ ...chrome, args: gpu });

let failed = 0;
const chosen = Object.entries(checks).filter(([name]) => !asked.length || asked.includes(name));
const queue = [...chosen];
await Promise.all(
  Array.from({ length: 5 }, async () => {
    for (let next = queue.shift(); next; next = queue.shift()) {
      const [name, check] = next;
      try {
        await check();
        console.log(`pass  ${name}`);
      } catch (error) {
        failed++;
        console.log(`FAIL  ${name}: ${error instanceof Error ? error.message.split("\n").slice(0, 3).join(" ") : error}`);
      }
    }
  }),
);
await browser.close();
server?.stop(true);
for (const p of new Set(problems)) console.log(`page error: ${p}`);
console.log(`${chosen.length - failed} of ${chosen.length} passed at ${base}`);
process.exit(failed || problems.length ? 1 : 0);
