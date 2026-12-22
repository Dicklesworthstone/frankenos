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
  Vector2,
  Vector3,
  WebGLRenderer,
} from "three";
import { RoundedBoxGeometry } from "three/addons/geometries/RoundedBoxGeometry.js";
import { EffectComposer } from "three/addons/postprocessing/EffectComposer.js";
import { OutputPass } from "three/addons/postprocessing/OutputPass.js";
import { RenderPass } from "three/addons/postprocessing/RenderPass.js";
import { UnrealBloomPass } from "three/addons/postprocessing/UnrealBloomPass.js";
import { glow, hexagon, hexEdges, HUE, iron, lettering, pane, pool, slab, studio, sutures } from "./kit";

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
  beside ? { at: [0.4, 0.05], away: Math.max(31, (44 * h) / w) } : { at: [0, -0.02], away: Math.max(33, (33 * h) / w) };

const CELL = 1.5;
const APART = 3.3;
const SIZE = 0.255;
const PITCH = 0.31;
const DECK = 0;
const LEDGE = -2.02;
const FLIGHT = 900;
const PAINT: Record<Kind, Color> = { free: new Color("#f4bb48"), held: new Color("#7df0d6"), spent: new Color("#3d2f26") };

interface Unit {
  at: Vector3;
  from: Vector3;
  to: Vector3;
  start: number;
  kind: Kind;
  turn: number;
}
const middle = (i: number) => {
  const a = (Math.PI / 3) * i + Math.PI / 3;
  return new Vector3(Math.cos(a) * APART, DECK, Math.sin(a) * APART);
};

export function world(canvas: HTMLCanvasElement, count: number, rich: boolean) {
  const renderer = new WebGLRenderer({ canvas, antialias: !rich, powerPreference: "high-performance" });
  renderer.toneMapping = ACESFilmicToneMapping;
  const scene = new Scene();
  scene.background = new Color("#000");
  scene.environment = studio(renderer);
  scene.environmentIntensity = 0.7;
  const camera = new PerspectiveCamera(26, 1, 1, 90);
  const key = new DirectionalLight("#fff0e2", 2.4);
  key.position.set(6, 10, 5);
  const rim = new DirectionalLight(HUE.thread, 3.2);
  rim.position.set(-8, 4, -7);
  const heart = new PointLight(HUE.units, 30, 9, 1.8);
  heart.position.set(0, 2.4, 0);
  scene.add(key, rim, heart, new AmbientLight("#3a2a28", 0.8));

  /* ---------- The layers ---------- */
  const base = new Group();
  const layer = (r: number, h: number, y: number, body: string, edge: string, name: string) => {
    const plate = new Mesh(slab(hexagon(r, r * 0.12), h, 0.06), iron(body, 0.36));
    plate.position.y = y;
    const lip = new Mesh(slab(hexagon(r + 0.066, r * 0.12), 0.035, 0), glow(edge, 2));
    lip.position.y = y + h - 0.12;
    const flat = (r + 0.08) * Math.cos(Math.PI / 6);
    const text = lettering(name, "#fff4e8", name.length * 0.3);
    text.position.set(Math.cos(Math.PI / 3) * flat, y + h * 0.42, Math.sin(Math.PI / 3) * flat);
    text.rotation.y = Math.PI / 6;
    base.add(plate, lip, text);
  };
  layer(5.55, 0.46, DECK - 0.46, "#142421", HUE.live, "SERVICES");
  layer(5.55, 0.78, DECK - 1.5, "#2e220e", HUE.units, "NUCLEUS");
  layer(6.35, 0.56, LEDGE - 0.56, "#3a1a13", HUE.thread, "FRAME");
  const seam = sutures(5.55, DECK - 1.6, 0.62, glow(HUE.thread, 1.5), 0.42);
  seam.position.y = -0.06;
  const floor = pool(HUE.thread, 26, 0.3);
  floor.position.y = LEDGE - 0.62;
  base.add(seam, floor);
  scene.add(base);

  /* ---------- The cells ---------- */
  const ring = (r: number, color: string, power: number) => {
    const shape = hexagon(r);
    shape.holes.push(hexagon(r - 0.07));
    return new Mesh(slab(shape, 0.05, 0), glow(color, power));
  };
  const heartRing = ring(CELL, HUE.units, 2.2);
  scene.add(heartRing);
  const cells = Array.from({ length: 6 }, (_, i) => {
    const group = new Group();
    group.position.copy(middle(i));
    const floorRing = ring(CELL, HUE.live, 1.7);
    const walls = new Mesh(slab(hexagon(CELL - 0.02), 1, 0), pane(HUE.live, 1, 0.055));
    const edges = hexEdges(CELL - 0.02, 1, HUE.live, 0.85);
    walls.renderOrder = 3;
    const child = new Group();
    const inner = new Mesh(slab(hexagon(0.53), 0.95, 0), pane(HUE.units, 1.1, 0.09));
    inner.renderOrder = 2;
    child.add(inner, hexEdges(0.53, 0.95, HUE.units, 0.95), ring(0.53, HUE.units, 1.8));
    child.position.set(0.7, 0.05, 0);
    child.visible = false;
    group.add(floorRing, walls, edges, child);
    scene.add(group);
    return { group, floorRing, walls, edges, child, tall: 0.02, mood: "empty" as Mood, flash: 0, flashed: new Color(HUE.thread), inside: 0 };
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
  const units: Unit[] = Array.from({ length: count }, () => ({ at: new Vector3(), from: new Vector3(), to: new Vector3(0, -99, 0), start: 0, kind: "free", turn: 0 }));
  units.forEach((_, i) => cubes.setColorAt(i, PAINT.free));
  const rim2 = hexagon(5.98, 0.7).getSpacedPoints(116);
  const rim3 = hexagon(5.68, 0.66).getSpacedPoints(110);
  const spots = {
    pool: (i: number) => new Vector3(((i % 6) - 2.5) * PITCH, 0.2 + Math.floor(i / 36) * PITCH, ((Math.floor(i / 6) % 6) - 2.5) * PITCH),
    cell: (c: number, i: number, narrow: boolean) => {
      const wide = narrow ? 4 : 5;
      return middle(c).add(new Vector3(((i % wide) - (wide - 1) / 2) * PITCH - (narrow ? 0.42 : 0), 0.2 + Math.floor(i / (wide * 5)) * PITCH, ((Math.floor(i / wide) % 5) - 2) * PITCH));
    },
    child: (c: number, i: number) => middle(c).add(new Vector3(0.7 + ((i % 2) - 0.5) * PITCH, 0.24 + Math.floor(i / 4) * PITCH, ((Math.floor(i / 2) % 2) - 0.5) * PITCH)),
    spent: (i: number) => {
      const p = i < 116 ? rim2[i]! : rim3[(i - 116) % 110]!;
      return new Vector3(p.x, LEDGE + 0.14 + Math.floor(i / 226) * PITCH, -p.y);
    },
  };
  let places = new Map<string, Unit[]>([["pool", [...units]]]);

  /** Sends each unit where the picture wants it. Units that need not move stay where they are. */
  function show(p: Picture, now: number, still = false) {
    const want = new Map<string, number>([["pool", p.pool], ["spent", p.spent]]);
    p.cells.forEach((c, i) => {
      want.set(`${i}`, c.free).set(`${i}h`, c.held).set(`${i}c`, c.child ?? 0);
      const cell = cells[i]!;
      cell.mood = c.mood;
      cell.child.visible = c.child !== undefined;
      cell.inside = c.free + c.held;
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
        const to =
          name === "pool" ? spots.pool(i)
          : name === "spent" ? spots.spent(i)
          : name.endsWith("c") ? spots.child(c, i)
          : name.endsWith("h") ? spots.cell(c, cell!.free + i, cell!.child !== undefined).add(new Vector3(0, 0.16, 0))
          : spots.cell(c, i, cell!.child !== undefined);
        const kind: Kind = name === "spent" ? "spent" : name.endsWith("h") ? "held" : "free";
        if (u.kind !== kind) {
          u.kind = kind;
          cubes.setColorAt(units.indexOf(u), PAINT[kind]);
          cubes.instanceColor!.needsUpdate = true;
        }
        if (u.to.distanceToSquared(to) < 1e-4) return;
        u.from.copy(u.at);
        u.to.copy(to);
        u.turn = (moved % 5) - 2;
        u.start = still ? 0 : now + Math.min(420, 14 * moved++);
        if (still) u.at.copy(to);
      });
  }
  function flash(i: number) {
    cells[i]!.flash = 1;
  }

  /* ---------- Drawing ---------- */
  let composer: EffectComposer | undefined;
  if (rich) {
    composer = new EffectComposer(renderer);
    composer.renderTarget1.samples = composer.renderTarget2.samples = 4;
    composer.addPass(new RenderPass(scene, camera));
    composer.addPass(new UnrealBloomPass(new Vector2(256, 256), 0.3, 0.65, 0.8));
    composer.addPass(new OutputPass());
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
  const axis = new Vector3(0.4, 1, 0.2).normalize();
  const one = new Vector3(1, 1, 1);
  const matrix = new Matrix4();
  const tint = new Color();
  let last = 0;
  /** Draws one frame. `sway` is the time the camera drifts by. Says whether anything is still moving. */
  function draw(now: number, sway: number) {
    const dt = Math.min(0.05, (now - last) / 1000);
    last = now;
    let moving = false;
    units.forEach((u, i) => {
      let turn = 0;
      if (u.start) {
        const t = Math.min(1, Math.max(0, (now - u.start) / FLIGHT));
        const e = t < 0.5 ? 4 * t ** 3 : 1 - (2 - 2 * t) ** 3 / 2;
        u.at.lerpVectors(u.from, u.to, e);
        u.at.y += Math.sin(Math.PI * t) * (0.8 + u.from.distanceTo(u.to) * 0.26);
        turn = Math.sin(Math.PI * t) * u.turn;
        moving = true;
        if (t >= 1) u.start = 0;
      }
      cubes.setMatrixAt(i, matrix.compose(u.at, spin.setFromAxisAngle(axis, turn), one));
    });
    cubes.instanceMatrix.needsUpdate = true;
    for (const c of cells) {
      const tall = c.mood === "empty" ? 0.02 : 1.75;
      if (Math.abs(tall - c.tall) > 0.004) moving = true;
      c.tall += (tall - c.tall) * Math.min(1, dt * 5);
      c.walls.scale.y = c.edges.scale.y = c.tall;
      c.walls.visible = c.edges.visible = c.tall > 0.05;
      if (c.flash > 0.01) moving = true;
      c.flash *= Math.exp(-dt * 2.2);
      tint.set(c.mood === "stopping" ? HUE.thread : c.mood === "live" ? HUE.live : "#5b504a").lerp(c.flashed, c.flash);
      const glass = c.walls.material as ShaderMaterial;
      glass.uniforms.tint!.value.copy(tint);
      glass.uniforms.strength!.value = 1 + c.flash * 1.6 + (c.mood === "stopping" ? 0.7 : 0);
      (c.edges.material as unknown as { color: Color }).color.copy(tint);
      const line = c.floorRing.material as MeshStandardMaterial;
      line.emissive.copy(tint);
      line.emissiveIntensity = c.mood === "empty" ? 0.5 : 1.8 + c.flash * 2;
    }
    lean.x += (lean.toX - lean.x) * Math.min(1, dt * 2.4);
    lean.y += (lean.toY - lean.y) * Math.min(1, dt * 2.4);
    if (Math.abs(lean.toX - lean.x) + Math.abs(lean.toY - lean.y) > 0.002) moving = true;
    const around = 0.3 + Math.sin(sway / 9000) * 0.16 + lean.x * 0.09;
    const above = 0.62 + Math.sin(sway / 13000) * 0.035 - lean.y * 0.05;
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
    flash,
    draw,
    resize,
    anchor,
    look: (x: number, y: number) => Object.assign(lean, { toX: x, toY: y }),
  };
}
