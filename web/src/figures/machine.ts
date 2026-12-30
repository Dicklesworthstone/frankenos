/** The opening: 256 units of budget moving between agents, as the kernel's own region code moves them. */
import { kernel, load } from "../client/engine";
import { BUDGET, Machine, type Event } from "../driver";
import { stand, world, type Picture } from "../scene/world";
import { $, $$, esc, onShow, reduced } from "./lib";

export default async function machine(root: HTMLElement) {
  await Promise.all([load(), document.fonts.load('700 96px "JetBrains Mono"')]);
  const stage = $(root, ".stage");
  const canvas = $<HTMLCanvasElement>(root, "canvas");
  const tags = $$<HTMLButtonElement>(root, ".agent-tag");
  const store = $(root, ".store");
  const log = $(root, "[data-log]");
  const say = $(root, "[data-say]");
  const controls = {
    pause: $<HTMLButtonElement>(root, '[data-do="pause"]'),
    stop: $<HTMLButtonElement>(root, '[data-do="stop"]'),
    over: $<HTMLButtonElement>(root, '[data-do="over"]'),
    stale: $<HTMLButtonElement>(root, '[data-do="stale"]'),
  };
  const m = new Machine((ops, from) => kernel(BUDGET, ops, from), Math.random, tags.length);
  const wide = matchMedia("(min-width: 1000px)");
  // The glow is a second pass over the picture, which is more than a phone should be asked for.
  let w: ReturnType<typeof world> | undefined;
  try {
    w = world(canvas, BUDGET, wide.matches);
  } catch {
    // No WebGL. The still picture stays, and the controls below it work all the same.
  }
  let playing = !reduced;
  let shown = false;
  let frame = 0;
  let timer = 0;
  let working = false;
  /** The camera's own clock. It stops with everything else. */
  let sway = 0;
  let last = 0;

  /* ---------- Drawing ---------- */
  function picture(): Picture {
    let spent = 0;
    for (const [, phase, , , used] of m.state.regions) if (phase !== 4) spent += used;
    return {
      pool: m.state.regions[0]![3],
      spent,
      cells: m.agents.map((a) => {
        if (!a) return { mood: "empty", free: 0, held: 0 };
        const [, , , free, , held] = m.state.regions[a.region]!;
        const child = a.child && m.state.regions[a.child.region];
        return { mood: a.stopping ? "stopping" : "live", free, held, child: child ? child[3] + child[5] : undefined };
      }),
    };
  }
  function draw(now: number) {
    frame = 0;
    const drift = playing && !reduced;
    if (drift) sway += Math.min(50, Math.max(0, now - last));
    last = now;
    if (!w) return;
    const moving = w.draw(now, sway);
    label(w);
    if (moving || drift) wake();
  }
  const wake = () => {
    if (shown) frame ||= requestAnimationFrame(draw);
  };
  function label(w: ReturnType<typeof world>) {
    const put = (el: HTMLElement, [x, y]: [number, number]) => (el.style.transform = `translate(${x.toFixed(1)}px,${y.toFixed(1)}px) translate(-50%,-100%)`);
    tags.forEach((t, i) => put(t, w.anchor(i)));
    put(store, w.anchor(-1));
  }
  function resize() {
    if (!w) return;
    const { clientWidth: x, clientHeight: y } = stage;
    w.resize(x, y, Math.min(wide.matches ? 1.6 : 2, devicePixelRatio || 1), stand(x, y, wide.matches));
    if (frame) cancelAnimationFrame(frame);
    draw(performance.now());
  }

  /* ---------- Words around it ---------- */
  function paint() {
    let free = 0;
    let held = 0;
    let spent = 0;
    for (const [, phase, , f, s, h] of m.state.regions) {
      if (phase === 4) continue;
      free += f;
      held += h;
      spent += s;
    }
    for (const [name, n] of Object.entries({ free, held, spent })) {
      $(root, `[data-bar="${name}"]`).style.flexGrow = String(n);
      $(root, `[data-n="${name}"]`).textContent = String(n);
    }
    $(root, "[data-total]").textContent = String(free + held + spent);
    $(store, "b").textContent = String(m.state.regions[0]![3]);
    m.agents.forEach((a, i) => {
      const tag = tags[i]!;
      tag.disabled = !a || a.stopping;
      tag.dataset.state = !a ? "empty" : a.stopping ? "stopping" : "live";
      $(tag, "b").textContent = a?.name ?? "";
      $(tag, "span").textContent = a?.say ?? "";
      if (a) tag.setAttribute("aria-label", `Stop ${a.name}`);
      else tag.removeAttribute("aria-label");
    });
    const alive = m.agents.some((a) => a && !a.stopping);
    controls.stop.disabled = controls.over.disabled = !alive;
    controls.stale.disabled = !m.old;
  }
  function record(e: Event) {
    const row = document.createElement("li");
    row.innerHTML = `<code>${esc(e.text)}</code><b${e.bad ? ' class="bad"' : ""}>${esc(e.reply)}</b>`;
    log.append(row);
    while (log.children.length > 3) log.firstElementChild!.remove();
  }

  /* ---------- Running ---------- */
  async function tick() {
    if (working) return;
    working = true;
    try {
      const event = await m.step();
      if (event) record(event);
      if (event?.bad) {
        const who = m.agents.findIndex((a) => a && a.region === event.region);
        if (who >= 0) w?.strike(who, performance.now(), reduced);
        say.textContent = `The kernel refused ${event.text}: ${event.reply}.`;
      }
      paint();
      w?.show(picture(), performance.now(), reduced);
      wake();
    } finally {
      working = false;
    }
    schedule();
  }
  /** Stopping runs quickly and even while paused. Ordinary work takes its time. */
  function schedule() {
    clearTimeout(timer);
    if (!shown || !(playing || m.busy)) return;
    const hurried = m.agents.some((a) => a?.stopping) || !playing;
    timer = window.setTimeout(tick, hurried ? 230 : 640);
  }
  tags.forEach((tag, i) =>
    tag.addEventListener("click", () => {
      const agent = m.agents[i];
      if (!agent) return;
      say.textContent = `Stopping ${agent.name}.`;
      m.stop(i);
      paint();
      schedule();
    }),
  );
  const icon = () => {
    controls.pause.setAttribute("aria-label", playing ? "Pause" : "Play");
    controls.pause.dataset.icon = playing ? "pause" : "play";
  };
  controls.pause.addEventListener("click", () => {
    playing = !playing;
    icon();
    schedule();
    wake();
  });
  controls.stop.addEventListener("click", () => {
    say.textContent = "Stopping every agent.";
    m.agents.forEach((_, i) => m.stop(i));
    paint();
    schedule();
  });
  controls.over.addEventListener("click", () => {
    const live = m.agents.flatMap((a, i) => (a && !a.stopping ? [i] : []));
    if (live.length) m.overspend(live[Math.floor(Math.random() * live.length)]!);
    schedule();
  });
  controls.stale.addEventListener("click", () => {
    m.tryOld();
    schedule();
  });
  if (!reduced)
    root.addEventListener("pointermove", (e) => {
      if (e.pointerType !== "mouse" || !playing) return;
      w?.look((e.clientX / innerWidth) * 2 - 1, (e.clientY / innerHeight) * 2 - 1);
      wake();
    });

  // Starts with a few agents already at work.
  for (let i = 0; i < 34; i++) {
    const event = await m.step();
    if (event) record(event);
  }
  paint();
  icon();
  if (w) {
    w.show(picture(), performance.now(), true);
    new ResizeObserver(resize).observe(stage);
    resize();
    // The cells rise into place before the still picture gives way.
    for (let i = 1; i <= 40; i++) w.draw(last - 2000 + i * 50, 0);
    label(w);
    root.dataset.live = "";
    // Browsers take the graphics card back from pages they put aside. The still picture covers for it.
    canvas.addEventListener("webglcontextlost", () => delete root.dataset.live);
    canvas.addEventListener("webglcontextrestored", () => {
      root.dataset.live = "";
      resize();
    });
  }
  onShow(stage, (on) => {
    shown = on;
    last = performance.now();
    schedule();
    wake();
  });
}
