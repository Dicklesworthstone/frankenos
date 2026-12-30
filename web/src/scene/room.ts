/**
 * The running machine, seen from above. In the middle is the kernel, in front of it the processes, and
 * behind it the three things a process can only reach through the kernel: the disk, with one tile for
 * each 4 KiB block, the network, and the audit log, a tower with one slab for each record. It is told
 * what the machine did and shows it.
 */
import {
  ACESFilmicToneMapping,
  AmbientLight,
  Color,
  DirectionalLight,
  Group,
  InstancedMesh,
  Matrix4,
  Mesh,
  MeshStandardMaterial,
  PerspectiveCamera,
  PointLight,
  Quaternion,
  Scene,
  ShaderMaterial,
  SphereGeometry,
  TorusGeometry,
  Vector2,
  Vector3,
  WebGLRenderer,
} from "three";
import { RoundedBoxGeometry } from "three/addons/geometries/RoundedBoxGeometry.js";
import { EffectComposer } from "three/addons/postprocessing/EffectComposer.js";
import { FXAAPass } from "three/addons/postprocessing/FXAAPass.js";
import { OutputPass } from "three/addons/postprocessing/OutputPass.js";
import { RenderPass } from "three/addons/postprocessing/RenderPass.js";
import { UnrealBloomPass } from "three/addons/postprocessing/UnrealBloomPass.js";
import { dither, glow, hexagon, HUE, iron, lip, pane, pool, rim, roundedRect, slab, studio, wall } from "./kit";

export const BLOCKS = 1024;
const SIDE = 32;
const SEATS = 5;
const PULSES = 140;
const SLABS = 26;
const AT = {
  kernel: new Vector3(0, 0, 0),
  disk: new Vector3(4.35, 0, -2.5),
  wire: new Vector3(-4.35, 0, -2.5),
  log: new Vector3(0, 0, -4.7),
};
const seat = (i: number) => {
  // The first sits in the middle, and the next ones to either side of it.
  const a = [0, -0.62, 0.62, -1.2, 1.2][i]!;
  return new Vector3(Math.sin(a) * 4.5, 0, Math.cos(a) * 4.5);
};
const DECK = 0.02;
const HEART = 0.62;

interface Pulse {
  from: Vector3;
  to: Vector3;
  high: number;
  start: number;
  last: number;
  size: number;
}
export interface Label {
  /** Where the label stands, in CSS pixels. */
  x: number;
  y: number;
  shown: boolean;
}

export function room(canvas: HTMLCanvasElement, rich: boolean) {
  const renderer = new WebGLRenderer({ canvas, antialias: !rich, powerPreference: "high-performance" });
  renderer.toneMapping = ACESFilmicToneMapping;
  const scene = new Scene();
  scene.background = new Color("#070506");
  const reflect = () => (scene.environment = studio(renderer, "#ffd9c4", HUE.sky));
  reflect();
  // It is drawn on the graphics card, and is gone when the browser takes the card back for a while.
  canvas.addEventListener("webglcontextrestored", reflect);
  scene.environmentIntensity = 0.62;
  const camera = new PerspectiveCamera(27, 1, 4, 90);
  const key = new DirectionalLight("#fff0e2", 2.1);
  key.position.set(5, 10, 6);
  const back = new DirectionalLight(HUE.sky, 2.4);
  back.position.set(-7, 5, -8);
  const heart = new PointLight(HUE.units, 26, 8, 1.8);
  heart.position.set(0, 1.9, 0);
  scene.add(key, back, heart, new AmbientLight("#33292c", 0.8));

  /* ---------- What stands still ---------- */
  const plate = (r: number, h: number, body: string, edge: string, power = 2) => {
    const g = new Group();
    const shape = hexagon(r, r * 0.14);
    g.add(new Mesh(slab(shape, h), iron(body, r > 5 ? 0.62 : 0.36)));
    const line = lip(shape, edge, power);
    line.position.y = h - 0.11;
    g.add(line);
    return g;
  };
  const ground = plate(7.6, 0.5, "#141112", "#6d5f58", 0.9);
  ground.position.y = -0.5;
  const under = pool(HUE.sky, 30, 0.12);
  under.position.y = -0.56;
  scene.add(ground, under);

  /** A channel in the floor, from the kernel to a station. */
  const channel = (to: Vector3, color: string, from: number, until: number) => {
    const length = to.length() - from - until;
    const strip = new Mesh(new RoundedBoxGeometry(0.1, 0.05, length, 2, 0.02), glow(color, 0.55));
    strip.position.copy(to).setLength(from + length / 2).setY(0.012);
    strip.lookAt(0, 0.012, 0);
    scene.add(strip);
    return strip.material as MeshStandardMaterial;
  };
  const lines = {
    disk: channel(AT.disk, HUE.live, 1.7, 2.1),
    wire: channel(AT.wire, HUE.sky, 1.7, 1.3),
    log: channel(AT.log, HUE.log, 1.7, 0.9),
  };
  const seats = Array.from({ length: SEATS }, (_, i) => channel(seat(i), HUE.units, 1.7, 0.95));

  const kernel = new Group();
  const core = plate(1.62, HEART, "#30240f", HUE.units, 2.2);
  const eye = new Mesh(slab(hexagon(0.78), 0.12, 0.05), glow(HUE.units, 1.2));
  eye.position.y = HEART + 0.01;
  // A refusal rises around the kernel as a red wall.
  const shield = new Mesh(wall(hexagon(1.9)), pane(HUE.thread, 1.5, 0.16));
  shield.position.y = DECK;
  shield.visible = false;
  shield.renderOrder = 5;
  kernel.add(core, eye, shield);
  scene.add(kernel);

  /* ---------- The disk ---------- */
  const disk = new Group();
  disk.position.copy(AT.disk);
  disk.rotation.y = -0.52;
  const tray = roundedRect(3.5, 3.5, 0.24);
  const bed = new Mesh(slab(tray, 0.2, 0.05), iron("#12211e", 0.4));
  const edge = lip(tray, HUE.live, 1.5, 0.03, 0.05);
  edge.position.y = 0.08;
  const tiles = new InstancedMesh(new RoundedBoxGeometry(0.085, 0.07, 0.085, 1, 0.014), new MeshStandardMaterial({ roughness: 0.5, emissive: "#ffffff", emissiveIntensity: 1 }), BLOCKS);
  const lit = tiles.material as MeshStandardMaterial;
  lit.onBeforeCompile = (s) => {
    s.fragmentShader = s.fragmentShader.replace("#include <emissivemap_fragment>", "#include <emissivemap_fragment>\ntotalEmissiveRadiance *= vColor.rgb;");
  };
  const tile = (i: number) => new Vector3(((i % SIDE) - (SIDE - 1) / 2) * 0.104, 0.225, (Math.floor(i / SIDE) - (SIDE - 1) / 2) * 0.104);
  /** How bright each block is now, and what it settles to: untouched, read, or written. */
  const heat = new Float32Array(BLOCKS);
  const state = new Uint8Array(BLOCKS);
  const COLD = new Color("#1b2b28");
  const READ = new Color("#2f8574");
  const WRITTEN = new Color("#e2a93e");
  const HOT = new Color("#e9fff8");
  const paint = new Color();
  for (let i = 0; i < BLOCKS; i++) {
    tiles.setMatrixAt(i, new Matrix4().setPosition(tile(i)));
    tiles.setColorAt(i, COLD);
  }
  disk.add(bed, edge, tiles);
  scene.add(disk);

  /* ---------- The network: a gate at the edge of the machine ---------- */
  const wire = new Group();
  wire.position.copy(AT.wire);
  wire.lookAt(0, 0, 0);
  const hoop = new Mesh(new TorusGeometry(1.05, 0.11, 18, 72), iron("#13222c", 0.34));
  const inner = new Mesh(new TorusGeometry(0.955, 0.024, 10, 72), glow(HUE.sky, 2));
  hoop.position.y = inner.position.y = 1.16;
  const foot = plate(0.66, 0.16, "#13222c", HUE.sky, 1.4);
  wire.add(hoop, inner, foot);
  scene.add(wire);
  const beyond = AT.wire.clone().multiplyScalar(2.1).setY(2.6);

  /* ---------- The audit log ---------- */
  const tower = new Group();
  tower.position.copy(AT.log);
  tower.add(plate(1.02, 0.2, "#1a1b2e", HUE.log, 1.4));
  const slabs = Array.from({ length: SLABS }, () => {
    const g = new Group();
    const shape = roundedRect(1.05, 1.05, 0.16);
    const body = new Mesh(slab(shape, 0.12, 0.03), iron("#24263f", 0.34));
    const line = lip(shape, HUE.log, 1.5, 0.018, 0.03);
    line.position.y = 0.05;
    g.add(body, line);
    g.visible = false;
    tower.add(g);
    return { g, body, line: line.material as MeshStandardMaterial, drop: 0 };
  });
  scene.add(tower);
  let records = 0;

  /* ---------- The processes ---------- */
  const cells = Array.from({ length: SEATS }, (_, i) => {
    const g = new Group();
    g.position.copy(seat(i)).setY(0.005);
    const shape = hexagon(0.86);
    const base = rim(shape, 0.024, HUE.live, 1.7);
    const top = rim(shape, 0.015, HUE.live, 1.5);
    const walls = new Mesh(wall(shape), pane(HUE.live, 1, 0.07));
    walls.renderOrder = 3;
    walls.position.y = 0.024;
    const body = new Mesh(new RoundedBoxGeometry(0.5, 0.5, 0.5, 3, 0.08), iron("#183531", 0.3));
    body.position.y = 0.26;
    g.add(base, top, walls, body);
    g.visible = false;
    scene.add(g);
    return { g, base, top, walls, body, id: -1, tall: 0, want: 0, flash: 0 };
  });
  const seatOf = (id: number) => cells.find((c) => c.id === id);

  /* ---------- What moves ---------- */
  const balls = new InstancedMesh(new SphereGeometry(0.085, 12, 8), new MeshStandardMaterial({ color: "#000", emissive: "#ffffff", emissiveIntensity: 2.6 }), PULSES);
  const ballLight = balls.material as MeshStandardMaterial;
  ballLight.onBeforeCompile = lit.onBeforeCompile;
  balls.frustumCulled = false;
  const nowhere = new Matrix4().makeScale(0, 0, 0);
  for (let i = 0; i < PULSES; i++) {
    balls.setMatrixAt(i, nowhere);
    balls.setColorAt(i, HOT);
  }
  scene.add(balls);
  const pulses: (Pulse | undefined)[] = Array(PULSES).fill(undefined);
  let slot = 0;
  function send(from: Vector3, to: Vector3, color: string, now: number, { high = 0.9, last = 520, size = 1 } = {}) {
    slot = (slot + 1) % PULSES;
    pulses[slot] = { from: from.clone(), to: to.clone(), high, start: now, last, size };
    balls.setColorAt(slot, paint.set(color));
    balls.instanceColor!.needsUpdate = true;
  }
  const over = (v: Vector3, y: number) => v.clone().setY(y);
  const jitter = () => new Vector3((Math.random() - 0.5) * 0.4, 0, (Math.random() - 0.5) * 0.4);
  const energy = { core: 0, disk: 0, wire: 0, log: 0, shield: 0 };

  const act = {
    /** A process appears in the first free seat. */
    enter(id: number) {
      const c = seatOf(id) ?? cells.find((c) => c.id < 0) ?? cells[SEATS - 1]!;
      Object.assign(c, { id, want: 1 });
    },
    leave(id: number) {
      const c = seatOf(id);
      if (c) Object.assign(c, { id: -1, want: 0, flash: 0 });
    },
    /** A system call: up from its process, and on to whatever it was for. */
    call(id: number, to: "disk" | "wire" | "log" | undefined, color: string, now: number) {
      const c = seatOf(id);
      if (!c) return;
      send(over(c.g.position, 0.6).add(jitter()), over(AT.kernel, HEART + 0.15).add(jitter()), color, now);
      energy.core = Math.min(1, energy.core + 0.16);
      if (to) energy[to] = 1;
    },
    refuse(id: number) {
      energy.shield = 1;
      const c = seatOf(id);
      if (c) c.flash = 1;
    },
    read(block: number) {
      if (state[block] === undefined) return;
      heat[block] = Math.max(heat[block]!, 0.55);
      state[block] ||= 1;
      energy.disk = 1;
    },
    write(block: number, now: number) {
      if (state[block] === undefined) return;
      if (heat[block]! < 0.4) send(over(AT.kernel, HEART + 0.1), disk.localToWorld(tile(block)), HUE.units, now, { high: 1.5, last: 620, size: 0.8 });
      heat[block] = 1;
      state[block] = 2;
      energy.disk = 1;
    },
    /** A packet that left the machine. */
    packet(color: string, now: number) {
      const gate = over(AT.wire, 1.16);
      send(over(AT.kernel, HEART + 0.2), gate, color, now, { high: 0.7, last: 560, size: 1.7 });
      send(gate, beyond, color, now + 560, { high: 0.2, last: 620, size: 1.7 });
      energy.wire = 1;
    },
    record(refused: boolean, now: number) {
      const s = slabs[Math.min(records, SLABS - 1)]!;
      if (records >= SLABS) slabs.push(slabs.shift()!);
      records++;
      const top = slabs[Math.min(records, SLABS) - 1] ?? s;
      top.g.visible = true;
      top.drop = 1;
      top.line.emissive.set(refused ? HUE.thread : HUE.log);
      slabs.forEach((x, i) => (x.g.position.y = 0.205 + i * 0.128));
      send(over(AT.kernel, HEART + 0.2), over(AT.log, 0.3 + Math.min(records, SLABS) * 0.128), refused ? HUE.thread : HUE.log, now, { high: 0.9, last: 480 });
      energy.log = 1;
    },
    /** A new machine: nothing running, nothing read, an empty log. */
    clear() {
      for (const c of cells) Object.assign(c, { id: -1, want: 0, flash: 0 });
      heat.fill(0);
      state.fill(0);
      tilesDirty = true;
      records = 0;
      for (const s of slabs) s.g.visible = false;
      pulses.fill(undefined);
      for (let i = 0; i < PULSES; i++) balls.setMatrixAt(i, nowhere);
    },
  };

  /* ---------- Drawing ---------- */
  let composer: EffectComposer | undefined;
  if (rich) {
    composer = new EffectComposer(renderer);
    composer.renderTarget1.samples = composer.renderTarget2.samples = 4;
    composer.addPass(new RenderPass(scene, camera));
    composer.addPass(new UnrealBloomPass(new Vector2(256, 256), 0.34, 0.6, 0.78));
    composer.addPass(new OutputPass());
    // The glowing lines are brighter than white, and multisampling alone leaves steps in them.
    composer.addPass(new FXAAPass());
    composer.addPass(dither());
  }
  const size = { w: 1, h: 1, away: 25 };
  /** `free` is the share of the width, at the right, that nothing covers. The machine stands in its middle. */
  function resize(w: number, h: number, ratio: number, free = 1) {
    Object.assign(size, { w, h, away: Math.max(25.6, 30 * (h / (w * free))) });
    renderer.setPixelRatio(ratio);
    renderer.setSize(w, h, false);
    composer?.setPixelRatio(ratio);
    composer?.setSize(w, h);
    camera.aspect = w / h;
    camera.setViewOffset(w, h, (-(1 - free) * w) / 2, free < 1 ? h * 0.035 : 0, w, h);
  }
  const m = new Matrix4();
  const still = new Quaternion();
  const point = new Vector3();
  const scale = new Vector3();
  const tint = new Color();
  const lean = { x: 0, y: 0, toX: 0, toY: 0 };
  let last = 0;
  function draw(now: number, sway: number) {
    const dt = Math.min(0.05, Math.max(0, (now - last) / 1000));
    last = now;
    let moving = false;
    pulses.forEach((p, i) => {
      if (!p) return;
      moving = true;
      const t = (now - p.start) / p.last;
      if (t >= 1) {
        pulses[i] = undefined;
        balls.setMatrixAt(i, nowhere);
        return;
      }
      if (t < 0) return void balls.setMatrixAt(i, nowhere);
      const e = t * t * (3 - 2 * t);
      point.lerpVectors(p.from, p.to, e);
      point.y += Math.sin(Math.PI * t) * p.high;
      balls.setMatrixAt(i, m.compose(point, still, scale.setScalar(p.size * (0.5 + 0.5 * Math.sin(Math.PI * Math.min(1, t * 1.15 + 0.08))))));
    });
    balls.instanceMatrix.needsUpdate = true;
    let cooling = false;
    for (let i = 0; i < BLOCKS; i++) {
      const h = heat[i]!;
      if (!h && !tilesDirty) continue;
      heat[i] = h < 0.02 ? 0 : h * Math.exp(-dt * 2.4);
      cooling ||= heat[i]! > 0;
      tiles.setColorAt(i, paint.copy([COLD, READ, WRITTEN][state[i]!]!).lerp(HOT, heat[i]! * 0.85));
    }
    if (cooling || tilesDirty) tiles.instanceColor!.needsUpdate = true;
    tilesDirty = cooling;
    moving ||= cooling;
    for (const c of cells) {
      if (Math.abs(c.want - c.tall) > 0.003 || c.flash > 0.01) moving = true;
      c.tall += (c.want - c.tall) * Math.min(1, dt * (c.want ? 7 : 5));
      c.flash *= Math.exp(-dt * 1.8);
      c.g.visible = c.tall > 0.02;
      c.walls.scale.y = 1.25 * c.tall;
      c.top.position.y = 1.25 * c.tall;
      c.body.scale.setScalar(Math.max(0.01, c.tall));
      c.body.position.y = 0.01 + 0.25 * c.tall;
      tint.set(HUE.live).lerp(paint.set(HUE.thread), c.flash);
      (c.walls.material as ShaderMaterial).uniforms.tint!.value.copy(tint);
      for (const r of [c.base, c.top]) (r.material as MeshStandardMaterial).emissive.copy(tint);
    }
    seats.forEach((s, i) => (s.emissiveIntensity = 0.25 + cells[i]!.tall * 0.7));
    for (const k of ["core", "disk", "wire", "log", "shield"] as const) {
      if (energy[k] > 0.01) moving = true;
      energy[k] *= Math.exp(-dt * (k === "shield" ? 1.7 : 2.6));
    }
    lines.disk.emissiveIntensity = 0.5 + energy.disk * 2.2;
    lines.wire.emissiveIntensity = 0.5 + energy.wire * 2.2;
    lines.log.emissiveIntensity = 0.5 + energy.log * 2.2;
    (eye.material as MeshStandardMaterial).emissiveIntensity = 0.9 + energy.core * 2.2;
    heart.intensity = 20 + energy.core * 34;
    shield.visible = energy.shield > 0.02;
    shield.scale.y = 0.3 + energy.shield * 1.5;
    (shield.material as ShaderMaterial).uniforms.strength!.value = energy.shield * 1.9;
    for (const s of slabs) {
      if (s.drop < 0.01) continue;
      moving = true;
      s.drop *= Math.exp(-dt * 5);
      s.line.emissiveIntensity = 1.4 + s.drop * 3;
    }
    lean.x += (lean.toX - lean.x) * Math.min(1, dt * 2.4);
    lean.y += (lean.toY - lean.y) * Math.min(1, dt * 2.4);
    const around = 0.24 + Math.sin(sway / 9000) * 0.12 + lean.x * 0.12;
    const above = 0.68 + Math.sin(sway / 12000) * 0.03 - lean.y * 0.07;
    camera.position.set(Math.sin(around) * Math.cos(above) * size.away, Math.sin(above) * size.away, Math.cos(around) * Math.cos(above) * size.away);
    camera.lookAt(0, 0.25, -0.35);
    if (composer) composer.render();
    else renderer.render(scene, camera);
    return moving;
  }
  let tilesDirty = true;

  const place = (v: Vector3, y: number, shown = true): Label => {
    point.copy(v).setY(y).project(camera);
    return { x: ((point.x + 1) / 2) * size.w, y: ((1 - point.y) / 2) * size.h, shown };
  };
  return {
    ...act,
    draw,
    resize,
    look: (x: number, y: number) => Object.assign(lean, { toX: x, toY: y }),
    /** Where the names go, after a frame is drawn. */
    labels: () => ({
      kernel: place(AT.kernel, HEART + 0.62),
      disk: place(AT.disk, 0.9),
      wire: place(AT.wire, 2.7),
      log: place(AT.log, 0.75 + Math.min(records, SLABS) * 0.128),
      seats: cells.map((c) => ({ id: c.id, ...place(c.g.position, 1.62, c.id >= 0) })),
    }),
  };
}
