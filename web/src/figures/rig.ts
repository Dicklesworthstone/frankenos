/** The kernel, running in this tab: a console to type at, and the machine around it. */
import { painted } from "../client/editor";
import type { Setup, Trace } from "../client/guest";
import { about, boot, earthquakes, entries, prepare, publish, type Entry, type Program, type Running } from "../client/machine";
import { blockOf, callName, errorName, refused, WORK, workOf } from "../client/outcome";
import { paint, type Language } from "../highlight";
import type { Line } from "../programs";
import { room } from "../scene/room";
import { $, $$, embedded, esc, fmt, onShow, reduced, seg, sleep } from "./lib";

export interface Shelf {
  /** What is typed for the visitor before the first prompt. */
  opening: string[];
  /** The prompt, for a program that prints none. */
  prompt: string;
  lines: Line[];
  setup: Setup;
}
/** What is typed at each program. */
const WRITTEN: Partial<Record<Program, Language>> = { sqlite: "sql", lua: "lua" };

export default async function rig(root: HTMLElement) {
  const shelf = embedded<Record<string, Shelf>>(root, "programs");
  const screen = $(root, "[data-screen]");
  const form = $<HTMLFormElement>(root, "form");
  const input = $<HTMLInputElement>(form, "input");
  const prompt = $(form, "[data-prompt]");
  const chips = $(root, "[data-chips]");
  const light = $(root, "[data-state]");
  const ticker = $(root, "[data-ticker]");
  const view = $(root, ".rig-view");
  const canvas = $<HTMLCanvasElement>(root, "canvas");
  const wide = matchMedia("(min-width: 1000px)");

  /* ---------- The machine around the console ---------- */
  let scene: ReturnType<typeof room> | undefined;
  try {
    await document.fonts.load('700 96px "JetBrains Mono"');
    scene = room(canvas, wide.matches);
  } catch {
    view.dataset.flat = "";
  }
  const names = Object.fromEntries($$(view, "[data-label]").map((el) => [el.dataset.label!, el]));
  const seats = $$(view, "[data-seat]");
  /** What the machine did and the page has not shown yet. */
  const queue: Trace[] = [];
  /** How much of that is kept. A program that never stops would fill the tab's memory with it. */
  const BACKLOG = 20_000;
  let shown = false;
  let frame = 0;
  let sway = 0;
  let last = 0;
  let who = 0;
  const meter = { ran: 0, calls: 0, blocks: 0, processes: 0, records: 0 };
  const written = new Set<number>();
  let log: Entry[] = [];

  /** Shows one thing the machine did. `loud` is false while there is a backlog, to spare the eye. */
  function play(t: Trace, now: number, loud: boolean) {
    switch (t.on) {
      case "start":
      case "fork":
        meter.processes++;
        if (t.on === "start") who = t.id;
        return scene?.enter(t.id);
      case "gone":
        return scene?.leave(t.id);
      case "call": {
        meter.calls++;
        who = t.id;
        const work = workOf(t.nr, t.args);
        if (loud) {
          scene?.call(t.id, work === "network" ? "wire" : undefined, WORK[work], now);
          tick(t);
        }
        return;
      }
      case "read":
        for (let i = 0; i < t.count; i += 8) scene?.read(blockOf(t.sector + i));
        return;
      case "write": {
        const block = blockOf(t.sector);
        if (block >= 0) written.add(block);
        meter.blocks = written.size;
        return scene?.write(block, now);
      }
      case "sent":
        return scene?.packet(WORK.network, now);
      case "audit": {
        meter.records++;
        const e = entries([t])[0]!;
        if (refused(e)) scene?.refuse(who);
        return scene?.record(refused(e), now);
      }
      case "ran":
        meter.ran = t.count;
        return;
      default:
    }
  }
  let twin: { nr: number; n: number; row: HTMLElement } | undefined;
  function tick({ nr, args, result }: Extract<Trace, { on: "call" }>) {
    if (twin?.nr === nr && twin.row.isConnected) {
      $(twin.row, "i").textContent = `×${++twin.n}`;
      return;
    }
    const row = document.createElement("li");
    twin = { nr, n: 1, row };
    row.style.setProperty("--c", WORK[workOf(nr, args)]);
    const answer = result === null ? "" : result < 0 && result > -200 ? errorName(result) : result > 65535 ? `0x${result.toString(16)}` : fmt(result);
    row.innerHTML = `<code>${esc(callName(nr))} <i></i></code><b${result !== null && result < 0 && result > -200 ? ' class="bad"' : ""}>${answer}</b>`;
    ticker.prepend(row);
    while (ticker.children.length > 8) ticker.lastElementChild!.remove();
  }
  const dials = Object.fromEntries($$(root, "[data-meter]").map((el) => [el.dataset.meter!, el])) as Record<keyof typeof meter, HTMLElement>;
  const eased = { ran: 0 };
  function gauges() {
    eased.ran += (meter.ran - eased.ran) * (reduced ? 1 : 0.16);
    if (meter.ran - eased.ran < 1000) eased.ran = meter.ran;
    dials.ran.textContent = eased.ran >= 1e6 ? `${(eased.ran / 1e6).toFixed(1)}M` : fmt(Math.round(eased.ran));
    for (const k of ["calls", "blocks", "processes", "records"] as const) dials[k].textContent = fmt(meter[k]);
  }
  function label() {
    if (!scene) return;
    const at = scene.labels();
    const put = (el: HTMLElement, { x, y }: { x: number; y: number }) => (el.style.transform = `translate(${x.toFixed(1)}px,${y.toFixed(1)}px) translate(-50%,-100%)`);
    for (const k of ["kernel", "disk", "wire", "log"] as const) put(names[k]!, at[k]);
    seats.forEach((el, i) => {
      const s = at.seats[i]!;
      el.hidden = !s.shown;
      if (!s.shown) return;
      put(el, s);
      el.textContent = `pid ${s.id + 3}`;
    });
  }
  function draw(now: number) {
    frame = 0;
    if (!reduced) sway += Math.min(50, now - last);
    last = now;
    const n = Math.max(3, Math.ceil(queue.length / 45));
    const step = Math.max(1, Math.floor(n / 5));
    for (let i = 0; i < n && queue.length; i++) play(queue.shift()!, now, i % step === 0);
    gauges();
    const moving = scene?.draw(now, sway);
    label();
    if (moving || queue.length || eased.ran !== meter.ran || (scene && !reduced)) wake();
  }
  const wake = () => {
    if (shown) frame ||= requestAnimationFrame(draw);
  };
  if (scene) {
    const resize = () => {
      scene!.resize(view.clientWidth, view.clientHeight, Math.min(wide.matches ? 1.6 : 2, devicePixelRatio || 1), wide.matches ? 0.56 : 1);
      if (frame) cancelAnimationFrame(frame);
      draw(performance.now());
    };
    new ResizeObserver(resize).observe(view);
    // Browsers take the graphics card back from pages they put aside. The labels wait for the picture.
    canvas.addEventListener("webglcontextlost", () => (view.style.visibility = "hidden"));
    canvas.addEventListener("webglcontextrestored", () => {
      view.style.visibility = "";
      resize();
    });
    if (matchMedia("(hover: hover)").matches)
      view.addEventListener("pointermove", (e) => {
        const box = view.getBoundingClientRect();
        scene!.look(((e.clientX - box.left) / box.width) * 2 - 1, ((e.clientY - box.top) / box.height) * 2 - 1);
      });
  }

  /* ---------- The console ---------- */
  let name = "sqlite" as Program;
  const language = () => WRITTEN[name] ?? "sh";
  const recolour = painted(input, language);
  function write(line: string) {
    input.value = line;
    recolour();
  }
  let running: Running | undefined;
  let turn = 0;
  let tail: Text | undefined;
  let busy = true;
  /** Characters of one program's output that stay on the screen. */
  const KEPT = 40_000;
  const down = () => (screen.scrollTop = screen.scrollHeight);
  function print(text: string, kind = "", html = esc(text)) {
    if (kind) {
      const line = document.createElement("p");
      line.className = kind;
      line.innerHTML = html;
      screen.append(line);
      tail = undefined;
    } else {
      if (!tail) {
        const block = document.createElement("pre");
        block.append((tail = document.createTextNode("")));
        screen.append(block);
      }
      tail.appendData(text);
      if (tail.length > KEPT) tail.deleteData(0, tail.length - KEPT);
      // A wide table is set smaller, so that it fits.
      const columns = tail.data.split("\n").reduce((most, l) => Math.max(most, l.length), 0);
      if (columns > 40) tail.parentElement!.style.setProperty("--cols", String(columns));
    }
    while (screen.children.length > 90) screen.firstElementChild!.remove();
    down();
  }
  function settle(waiting: boolean) {
    busy = !waiting;
    form.toggleAttribute("data-busy", busy);
    light.textContent = waiting ? "running" : "working";
    light.dataset.on = "";
    if (!waiting) return;
    // What the program left on its last line is its prompt.
    const text = tail?.data ?? "";
    const cut = text.lastIndexOf("\n") + 1;
    const rest = text.slice(cut);
    if (rest) tail!.data = text.slice(0, cut);
    prompt.textContent = rest.trim() || shelf[name]!.prompt;
    if (tail && !tail.data) {
      tail.parentElement?.remove();
      tail = undefined;
    }
    publish(name, [...log]);
    for (const go of waiters.splice(0)) go();
  }
  const waiters: (() => void)[] = [];
  const idle = () => new Promise<void>((resolve) => (busy ? waiters.push(resolve) : resolve()));
  function enter(line: string) {
    if (!running || busy) return;
    const mark = prompt.textContent!;
    print(`${mark} ${line}`, "typed", `<b>${esc(mark)}</b> ${paint(line, language())}`);
    settle(false);
    running.type(`${line}\n`);
  }
  /** Whoever typed last has the keyboard. A line that is being typed for the visitor stops when they start. */
  let hand = 0;
  let typing = false;
  /** Types a line as a person would, only faster. False if someone else took over. */
  async function type(line: string) {
    const [mine, here] = [++hand, turn];
    const lost = () => mine !== hand || here !== turn;
    await idle();
    if (lost()) return false;
    typing = true;
    for (let i = 0; i <= line.length && !reduced; i += Math.max(1, Math.ceil(line.length / 26))) {
      write(line.slice(0, i));
      await sleep(14);
      if (lost()) return false;
    }
    typing = false;
    write("");
    enter(line);
    return true;
  }
  const takeOver = (clear: boolean) => {
    if (typing && clear) write("");
    typing = false;
    hand++;
  };
  input.addEventListener("beforeinput", () => takeOver(true));
  input.addEventListener("input", () => takeOver(false));

  /** The machine is off, and why. */
  function off(why: string, kind = "boot bad") {
    print(why, kind);
    light.textContent = "off";
    delete light.dataset.on;
  }
  async function start(next: Program) {
    const mine = ++turn;
    running?.stop();
    running = undefined;
    name = next;
    const program = shelf[name]!;
    queue.length = 0;
    log = [];
    written.clear();
    Object.assign(meter, { ran: 0, calls: 0, blocks: 0, processes: 0, records: 0 });
    eased.ran = 0;
    scene?.clear();
    ticker.replaceChildren();
    screen.replaceChildren();
    tail = undefined;
    write("");
    typing = false;
    busy = true;
    form.dataset.busy = "";
    light.textContent = "loading";
    delete light.dataset.on;
    for (const el of $$(root, "[data-of]")) el.hidden = el.dataset.of !== name;
    chips.replaceChildren(
      ...program.lines.map((l) => {
        const b = document.createElement("button");
        b.type = "button";
        b.className = "chip";
        b.textContent = l.name;
        b.addEventListener("click", () => void type(l.type));
        return b;
      }),
    );
    try {
      const facts = about().disks[name];
      print(`kernel    FrankenOS nucleus, aarch64`, "boot");
      print(`disk      GPT, ext4, 4 MiB`, "boot");
      const extra = name === "sqlite" ? { files: { "quakes.csv": await earthquakes() } } : {};
      await prepare(name);
      if (mine !== turn) return;
      const from = performance.now();
      let first = true;
      const machine = await boot(name, { ...program.setup, ...extra }, {
        report(r) {
          if (mine !== turn) return;
          if (first) {
            first = false;
            print(`program   /data/${facts.path}, ${fmt(facts.bytes)} bytes`, "boot");
            print(`sha-256   ${facts.sha256.slice(0, 24)}… matches`, "boot good");
            print(`started   ${Math.max(1, Math.round(performance.now() - from))} ms after power-on`, "boot good");
          }
          log.push(...entries(r.trace));
          for (const t of r.trace) queue.push(t);
          // The oldest are counted without a show.
          if (queue.length > BACKLOG) for (const t of queue.splice(0, queue.length - BACKLOG)) play(t, performance.now(), false);
          if (r.text) print(r.text);
          wake();
        },
        waiting: () => mine === turn && settle(true),
        ended: () => mine === turn && off("The program ended. Boot it again to go on.", "boot"),
        failed: (why) => mine === turn && off(why),
      });
      if (mine !== turn) return machine.stop();
      running = machine;
      for (const line of program.opening) if (!(await type(line))) return;
    } catch (error) {
      if (mine !== turn) return;
      off("The machine didn’t load. Boot it again to retry.");
      console.error(error);
    }
  }

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const line = input.value;
    if (busy || typing || !line.trim()) return;
    write("");
    enter(line);
  });
  screen.addEventListener("click", () => {
    if (!getSelection()?.toString() && matchMedia("(hover: hover)").matches) input.focus({ preventScroll: true });
  });
  seg(root, "program", (v) => void start(v as Program));
  $(root, '[data-do="again"]').addEventListener("click", () => void start(name));
  let begun = false;
  onShow(root, (now) => {
    shown = now;
    if (now && !begun) {
      begun = true;
      void start(name);
    }
    last = performance.now();
    wake();
  });
}
