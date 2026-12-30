/**
 * The machine in the opening, in three dimensions: seven cells on a stack of layers. The middle cell
 * holds the budget nobody has been given, the six around it are agents, and what has been spent lies
 * on the ledge below. It draws what it is told and decides nothing.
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
import { BEVEL, dither, glow, hexagon, HUE, iron, lettering, lip, pane, pool, rim, slab, studio, sutures, wall } from "./kit";

export type Kind = "free" | "held" | "spent";
export type Mood = "empty" | "live" | "stopping";
export interface Cell {
  mood: Mood;
  free: number;
  held: number;
  child?: number;
}
export interface Picture {
  pool: number;
  spent: number;
  cells: Cell[];
}
export interface View {
  /** Where the machine's middle stands, from -1 to 1 across and up the canvas. */
  at: [x: number, y: number];
  /** How far the camera stands off. */
  away: number;
}

/** Where the machine stands in the opening: beside the words on a wide screen, in the middle of its own block on a phone. */
export const stand = (w: number, h: number, beside: boolean): View =>
  beside ? { at: [0.4, 0.05], away: Math.max(29, (42 * h) / w) } : { at: [0, -0.02], away: Math.max(33, (33 * h) / w) };

const CELL = 1.5;
const APART = 3.3;
const SIZE = 0.255;
const PITCH = 0.31;
/** A cube on the deck rests on its lowest face. */
const REST = SIZE / 2 + 0.006;
const DECK = 0;
const LEDGE = -2.02;
const [TOP, BASE] = [5.55, 6.4];
const FLIGHT = 900;
const PAINT: Record<Kind, Color> = { free: new Color("#f4bb48"), held: new Color("#7df0d6"), spent: new Color("#4a382c") };

interface Unit {
  at: Vector3;
  from: Vector3;
  to: Vector3;
  start: number;
  kind: Kind;
  tumble: number;
  yaw: number;
  yawTo: number;
}
interface Spot {
  at: Vector3;
  yaw: number;
}
const middle = (i: number) => {
  const a = (Math.PI / 3) * i + Math.PI / 3;
  return new Vector3(Math.cos(a) * APART, DECK, Math.sin(a) * APART);
};
/** Places on the ledge around the machine: two rows along each side, in line with it, and more on top. */
const ledge = (() => {
  const spots: Spot[] = [];
  const inner = TOP * Math.cos(Math.PI / 6) + BEVEL;
  const outer = BASE * Math.cos(Math.PI / 6);
  const along = 15;
  for (let level = 0; level < 2; level++)
    for (const share of [0.3, 0.74])
      for (let i = 0; i < along; i++)
        for (let side = 0; side < 6; side++) {
          const a = (Math.PI / 3) * side;
          const r = inner + (outer - inner) * share;
          const t = (i - (along - 1) / 2) * PITCH;
          spots.push({ at: new Vector3(Math.cos(a) * r - Math.sin(a) * t, LEDGE + REST + level * PITCH, Math.sin(a) * r + Math.cos(a) * t), yaw: -a });
        }
  return spots;
})();

export function world(canvas: HTMLCanvasElement, count: number, rich: boolean) {
  const renderer = new WebGLRenderer({ canvas, antialias: !rich, powerPreference: "high-performance" });
  renderer.toneMapping = ACESFilmicToneMapping;
  const scene = new Scene();
  scene.background = new Color("#000");
  const reflect = () => (scene.environment = studio(renderer));
  reflect();
  // It is drawn on the graphics card, and is gone when the browser takes the card back for a while.
  canvas.addEventListener("webglcontextrestored", reflect);
  scene.environmentIntensity = 0.7;
  const camera = new PerspectiveCamera(26, 1, 4, 90);
  const key = new DirectionalLight("#fff0e2", 2.4);
  key.position.set(6, 10, 5);
  const back = new DirectionalLight(HUE.thread, 3.2);
  back.position.set(-8, 4, -7);
  const heart = new PointLight(HUE.units, 30, 9, 1.8);
  heart.position.set(0, 2.4, 0);
  scene.add(key, back, heart, new AmbientLight("#3a2a28", 0.8));

  /* ---------- The layers ---------- */
  const base = new Group();
  const layer = (r: number, h: number, y: number, body: string, edge: string, name: string) => {
    const shape = hexagon(r, r * 0.12);
    const plate = new Mesh(slab(shape, h), iron(body, 0.36));
    plate.position.y = y;
    const line = lip(shape, edge, 2);
    line.position.y = y + h - 0.13;
    const flat = r * Math.cos(Math.PI / 6) + BEVEL + 0.03;
    const text = lettering(name, "#fff4e8", name.length * 0.3);
    text.position.set(Math.cos(Math.PI / 3) * flat, y + (h - 0.13) / 2, Math.sin(Math.PI / 3) * flat);
    text.rotation.y = Math.PI / 6;
    base.add(plate, line, text);
  };
  layer(TOP, 0.5, DECK - 0.5, "#142421", HUE.live, "SERVICES");
  layer(TOP, 0.78, DECK - 1.54, "#2e220e", HUE.units, "NUCLEUS");
  layer(BASE, 0.56, LEDGE - 0.56, "#3a1a13", HUE.thread, "FRAME");
  // They hold the two upper layers together, across the gap between them.
  const seam = sutures(TOP, DECK - 0.63, 0.62, glow(HUE.thread, 1.5), 0.4, 3.4);
  const floor = pool(HUE.thread, 26, 0.26);
  floor.position.y = LEDGE - 0.62;
  base.add(seam, floor);
  scene.add(base);

  /* ---------- The cells ---------- */
  const heartRing = rim(hexagon(CELL), 0.03, HUE.units, 2.2);
  scene.add(heartRing);
  const cells = Array.from({ length: 6 }, (_, i) => {
    const group = new Group();
    group.position.copy(middle(i));
    const shape = hexagon(CELL);
    const foot = rim(shape, 0.03, HUE.live, 1.7);
    const crown = rim(shape, 0.016, HUE.live, 1.4);
    const walls = new Mesh(wall(shape), pane(HUE.live, 1, 0.055));
    walls.position.y = 0.03;
    walls.renderOrder = 3;
    const child = new Group();
    const small = hexagon(0.53);
    const inner = new Mesh(wall(small), pane(HUE.units, 1.1, 0.09));
    inner.position.y = 0.02;
    inner.scale.y = 0.93;
    inner.renderOrder = 2;
    const lid = rim(small, 0.012, HUE.units, 1.5);
    lid.position.y = 0.94;
    child.add(inner, lid, rim(small, 0.02, HUE.units, 1.8));
    child.position.set(0.68, 0, 0);
    child.visible = false;
    // What asking for too much looks like from outside: something runs at the wall and is thrown back.
    const shot = new Mesh(new SphereGeometry(0.13, 16, 12), glow(HUE.thread, 3.4));
    shot.visible = false;
    group.add(foot, crown, walls, child, shot);
    scene.add(group);
    return { group, foot, crown, walls, child, shot, shotAt: 0, struck: false, tall: 0.02, mood: "empty" as Mood, flash: 0 };
  });

  /* ---------- The units ---------- */
  const skin = new MeshStandardMaterial({ roughness: 0.36, emissive: "#ffffff", emissiveIntensity: 0.26 });
  // Each cube glows in its own color, so that a spent one goes dark.
  skin.onBeforeCompile = (s) => {
    s.fragmentShader = s.fragmentShader.replace("#include <emissivemap_fragment>", "#include <emissivemap_fragment>\ntotalEmissiveRadiance *= vColor.rgb;");
  };
  const cubes = new InstancedMesh(new RoundedBoxGeometry(SIZE, SIZE, SIZE, 2, 0.045), skin, count);
  cubes.frustumCulled = false;
  scene.add(cubes);
  const units: Unit[] = Array.from({ length: count }, () => ({ at: new Vector3(), from: new Vector3(), to: new Vector3(0, -99, 0), start: 0, kind: "free", tumble: 0, yaw: 0, yawTo: 0 }));
  units.forEach((_, i) => cubes.setColorAt(i, PAINT.free));
  const spot = (x: number, y: number, z: number, from?: Vector3): Spot => ({ at: new Vector3(x, DECK + REST + y * PITCH, z).add(from ?? new Vector3()), yaw: 0 });
  const spots = {
    pool: (i: number) => spot(((i % 6) - 2.5) * PITCH, Math.floor(i / 36), ((Math.floor(i / 6) % 6) - 2.5) * PITCH),
    cell(c: number, i: number, narrow: boolean) {
      const wide = narrow ? 4 : 5;
      return spot(((i % wide) - (wide - 1) / 2) * PITCH - (narrow ? 0.46 : 0), Math.floor(i / (wide * 5)), ((Math.floor(i / wide) % 5) - 2) * PITCH, middle(c));
    },
    child: (c: number, i: number) => spot(0.68 + ((i % 2) - 0.5) * PITCH, Math.floor(i / 4), ((Math.floor(i / 2) % 2) - 0.5) * PITCH, middle(c)),
    // Spread around the machine before a row fills up.
    spent: (i: number) => ledge[i % ledge.length]!,
  };
  let places = new Map<string, Unit[]>([["pool", [...units]]]);

  /** Sends each unit where the picture wants it. Units that need not move stay where they are. */
  function show(p: Picture, now: number, still = false) {
    const want = new Map<string, number>([["pool", p.pool], ["spent", p.spent]]);
    p.cells.forEach((c, i) => {
      want.set(`${i}`, c.free).set(`${i}h`, c.held).set(`${i}c`, c.child ?? 0);
      cells[i]!.mood = c.mood;
      cells[i]!.child.visible = c.child !== undefined;
    });
    const next = new Map<string, Unit[]>();
    const loose: Unit[] = [];
    for (const [name, list] of places) {
      const keep = Math.min(list.length, want.get(name) ?? 0);
      next.set(name, list.slice(0, keep));
      loose.push(...list.slice(keep));
    }
    for (const [name, n] of want) {
      const list = next.get(name) ?? next.set(name, []).get(name)!;
      while (list.length < n && loose.length) list.push(loose.pop()!);
    }
    places = next;
    let moved = 0;
    for (const [name, list] of places)
      list.forEach((u, i) => {
        const c = Number(name[0]);
        const cell = p.cells[c];
        const narrow = cell?.child !== undefined;
        const to =
          name === "pool" ? spots.pool(i)
          : name === "spent" ? spots.spent(i)
          : name.endsWith("c") ? spots.child(c, i)
          : name.endsWith("h") ? spots.cell(c, cell!.free + i, narrow)
          : spots.cell(c, i, narrow);
        // Reserved units hover over their places.
        if (name.endsWith("h")) to.at.y += 0.17;
        const kind: Kind = name === "spent" ? "spent" : name.endsWith("h") ? "held" : "free";
        if (u.kind !== kind) {
          u.kind = kind;
          cubes.setColorAt(units.indexOf(u), PAINT[kind]);
          cubes.instanceColor!.needsUpdate = true;
        }
        if (u.to.distanceToSquared(to.at) < 1e-4) return;
        u.from.copy(u.at);
        u.to.copy(to.at);
        u.yawTo = to.yaw;
        u.tumble = (moved % 5) - 2;
        u.start = still ? 0 : now + Math.min(420, 14 * moved++);
        if (still) {
          u.at.copy(to.at);
          u.yaw = to.yaw;
        }
      });
  }
  /** An agent runs at the wall of its cell, which lights up where it is thrown back. */
  function strike(i: number, now: number, still = false) {
    Object.assign(cells[i]!, still ? { flash: 1 } : { shotAt: now, struck: false });
  }

  /* ---------- Drawing ---------- */
  let composer: EffectComposer | undefined;
  if (rich) {
    composer = new EffectComposer(renderer);
    composer.renderTarget1.samples = composer.renderTarget2.samples = 4;
    composer.addPass(new RenderPass(scene, camera));
    composer.addPass(new UnrealBloomPass(new Vector2(256, 256), 0.3, 0.65, 0.8));
    composer.addPass(new OutputPass());
    // The glowing lines are brighter than white, and multisampling alone leaves steps in them.
    composer.addPass(new FXAAPass());
    composer.addPass(dither());
  }
  const view: View = { at: [0, 0], away: 30 };
  const size = { w: 1, h: 1 };
  const lean = { x: 0, y: 0, toX: 0, toY: 0 };
  function resize(w: number, h: number, ratio: number, next: View) {
    Object.assign(view, next);
    Object.assign(size, { w, h });
    renderer.setPixelRatio(ratio);
    renderer.setSize(w, h, false);
    composer?.setPixelRatio(ratio);
    composer?.setSize(w, h);
    camera.aspect = w / h;
    camera.setViewOffset(w, h, (-view.at[0] * w) / 2, (view.at[1] * h) / 2, w, h);
  }
  const spin = new Quaternion();
  const turn = new Quaternion();
  const up = new Vector3(0, 1, 0);
  const axis = new Vector3(0.4, 1, 0.2).normalize();
  const one = new Vector3(1, 1, 1);
  const matrix = new Matrix4();
  const tint = new Color();
  const alarm = new Color(HUE.thread);
  let last = 0;
  /** Draws one frame. `sway` is the time the camera drifts by. Says whether anything is still moving. */
  function draw(now: number, sway: number) {
    const dt = Math.min(0.05, Math.max(0, (now - last) / 1000));
    last = now;
    let moving = false;
    units.forEach((u, i) => {
      let tumble = 0;
      let yaw = u.yaw;
      if (u.start) {
        const t = Math.min(1, Math.max(0, (now - u.start) / FLIGHT));
        const e = t < 0.5 ? 4 * t ** 3 : 1 - (2 - 2 * t) ** 3 / 2;
        u.at.lerpVectors(u.from, u.to, e);
        u.at.y += Math.sin(Math.PI * t) * (0.8 + u.from.distanceTo(u.to) * 0.26);
        tumble = Math.sin(Math.PI * t) * u.tumble;
        yaw += (u.yawTo - u.yaw) * e;
        moving = true;
        if (t >= 1) {
          u.start = 0;
          u.yaw = u.yawTo;
        }
      }
      spin.setFromAxisAngle(axis, tumble).multiply(turn.setFromAxisAngle(up, yaw));
      cubes.setMatrixAt(i, matrix.compose(u.at, spin, one));
    });
    cubes.instanceMatrix.needsUpdate = true;
    cells.forEach((c, i) => {
      const tall = c.mood === "empty" ? 0.02 : 1.75;
      if (Math.abs(tall - c.tall) > 0.004) moving = true;
      c.tall += (tall - c.tall) * Math.min(1, dt * 5);
      c.walls.scale.y = c.tall;
      c.crown.position.y = c.tall;
      c.walls.visible = c.crown.visible = c.tall > 0.05;
      if (c.shotAt) {
        const t = (now - c.shotAt) / 620;
        const out = t < 0.42 ? (t / 0.42) ** 2 : Math.max(0, 1 - ((t - 0.42) / 0.58) * 1.5);
        const away = middle(i).normalize();
        c.shot.visible = t < 1;
        c.shot.position.set(away.x * out * 1.17, 1.12 + Math.sin(t * Math.PI) * 0.16, away.z * out * 1.17);
        c.shot.scale.setScalar(t < 0.42 ? 1 : Math.max(0.01, 1 - (t - 0.42) * 1.6));
        if (t >= 0.42 && !c.struck) {
          c.struck = true;
          c.flash = 1;
        }
        if (t >= 1) c.shotAt = 0;
        moving = true;
      }
      if (c.flash > 0.01) moving = true;
      c.flash *= Math.exp(-dt * 2.2);
      tint.set(c.mood === "stopping" ? HUE.thread : c.mood === "live" ? HUE.live : "#5b504a").lerp(alarm, c.flash);
      const glass = c.walls.material as ShaderMaterial;
      glass.uniforms.tint!.value.copy(tint);
      glass.uniforms.strength!.value = 1 + c.flash * 1.8 + (c.mood === "stopping" ? 0.7 : 0);
      for (const [line, power] of [[c.foot, 1.8], [c.crown, 1.4]] as const) {
        const m = line.material as MeshStandardMaterial;
        m.emissive.copy(tint);
        m.emissiveIntensity = c.mood === "empty" ? 0.5 : power + c.flash * 2;
      }
    });
    lean.x += (lean.toX - lean.x) * Math.min(1, dt * 2.4);
    lean.y += (lean.toY - lean.y) * Math.min(1, dt * 2.4);
    if (Math.abs(lean.toX - lean.x) + Math.abs(lean.toY - lean.y) > 0.002) moving = true;
    const around = 0.3 + Math.sin(sway / 9000) * 0.16 + lean.x * 0.09;
    const above = 0.6 + Math.sin(sway / 13000) * 0.035 - lean.y * 0.05;
    camera.position.set(Math.sin(around) * Math.cos(above) * view.away, Math.sin(above) * view.away, Math.cos(around) * Math.cos(above) * view.away);
    camera.lookAt(0, -0.35, 0);
    if (composer) composer.render();
    else renderer.render(scene, camera);
    return moving;
  }
  const point = new Vector3();
  /** Where a cell's label stands, in CSS pixels. Cell -1 is the one in the middle. */
  function anchor(i: number): [x: number, y: number] {
    if (i < 0) point.set(0, Math.max(0.6, 0.35 + Math.ceil((places.get("pool")?.length ?? 0) / 36) * PITCH), 0);
    else point.copy(middle(i)).setY(2.02);
    point.project(camera);
    return [((point.x + 1) / 2) * size.w, ((1 - point.y) / 2) * size.h];
  }
  return {
    show,
    strike,
    draw,
    resize,
    anchor,
    look: (x: number, y: number) => Object.assign(lean, { toX: x, toY: y }),
  };
}
