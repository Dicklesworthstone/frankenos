/** One object for each idea. They are rendered once, by src/art.ts, for the chapters and the share cards. */
import {
  BoxGeometry,
  CatmullRomCurve3,
  Color,
  CylinderGeometry,
  Group,
  InstancedMesh,
  Matrix4,
  Mesh,
  MeshStandardMaterial,
  Quaternion,
  Shape,
  SphereGeometry,
  TorusGeometry,
  TubeGeometry,
  Vector3,
  type BufferGeometry,
  type Material,
} from "three";
import { RoundedBoxGeometry } from "three/addons/geometries/RoundedBoxGeometry.js";
import { HUE, bone, candy, glow, hexagon, hexEdges, iron, lettering, metal, pane, pool, roundedRect, slab, sutures } from "./kit";

const put = <T extends Mesh | Group>(o: T, x = 0, y = 0, z = 0) => {
  o.position.set(x, y, z);
  return o;
};
const solid = (g: BufferGeometry, m: Material) => {
  const mesh = new Mesh(g, m);
  mesh.castShadow = mesh.receiveShadow = true;
  return mesh;
};
const block = (w: number, h: number, d: number, m: Material, r = 0.08) => solid(new RoundedBoxGeometry(w, h, d, 4, r), m);
/** Many small cubes in one draw. */
function cubes(at: Vector3[], size: number, m: Material) {
  const mesh = new InstancedMesh(new RoundedBoxGeometry(size, size, size, 3, size * 0.16), m, at.length);
  at.forEach((p, i) => mesh.setMatrixAt(i, new Matrix4().compose(p, new Quaternion(), new Vector3(1, 1, 1))));
  mesh.castShadow = true;
  return mesh;
}
/** A hexagonal glass case: faces, rims and uprights. */
function glass(r: number, h: number, color: string, strength = 1, base = 0.07) {
  const g = new Group();
  const walls = new Mesh(slab(hexagon(r), h, 0.02), pane(color, strength, base));
  walls.renderOrder = 2 + r;
  const rim = (y: number) => put(new Mesh(new TubeGeometry(new CatmullRomCurve3(hexagon(r).getSpacedPoints(96).map((p) => new Vector3(p.x, 0, -p.y)), true), 220, 0.018 + r * 0.004, 8, true), glow(color, 1.7)), 0, y, 0);
  g.add(walls, rim(0), rim(h), hexEdges(r, h, color, 0.75));
  return g;
}
/** Budget cubes heaped in the middle of a hexagon. */
function heap(count: number, size: number, r: number) {
  const at: Vector3[] = [];
  const pitch = size * 1.22;
  const side = Math.floor((r * 1.1) / pitch);
  for (let y = 0; at.length < count && y < 9; y++)
    for (let i = 0; i < side * side && at.length < count; i++)
      at.push(new Vector3(((i % side) - (side - 1) / 2) * pitch, size / 2 + y * pitch, (Math.floor(i / side) - (side - 1) / 2) * pitch));
  return at;
}

/* ---------- The things themselves ---------- */
function key(m: Material) {
  const g = new Group();
  g.add(solid(new TorusGeometry(0.62, 0.17, 20, 56), m));
  g.add(put(block(0.26, 2.5, 0.24, m, 0.09), 0, -1.86, 0));
  g.add(put(block(0.56, 0.24, 0.22, m, 0.06), 0.34, -2.92, 0));
  g.add(put(block(0.4, 0.24, 0.22, m, 0.06), 0.27, -2.46, 0));
  g.add(put(block(0.44, 0.18, 0.3, m, 0.06), 0, -0.84, 0));
  return g;
}
/** Every key you own, on one ring. */
function keys(hue: string) {
  const g = new Group();
  const ring = solid(new TorusGeometry(1.25, 0.075, 18, 90), metal("#d9cfc4"));
  g.add(put(ring, 0, 1.35, 0));
  const kinds = [bone(), metal(hue), metal("#e8b04a"), bone(), metal("#8a7d74")];
  kinds.forEach((m, i) => {
    const k = key(m);
    const a = -Math.PI / 2 + (i - 2) * 0.33;
    k.position.set(Math.cos(a) * 1.25, 1.35 + Math.sin(a) * 1.25 - 0.5, (i % 2 ? 0.3 : -0.12) + i * 0.05);
    k.rotation.set(0.1, (i - 2) * 0.22, (i - 2) * 0.27);
    g.add(k);
  });
  return g;
}
/** The machine, pulled apart: hardware, Frame, Nucleus, services, zones. */
export function stack(hue: string, gap = 0.62) {
  const g = new Group();
  const r = 3.1;
  const layers: [string, string, number, string][] = [
    ["HARDWARE", "#2a2322", 0.3, "#8b7d74"],
    ["FRAME", "#3a1b14", 0.34, HUE.thread],
    ["NUCLEUS", "#30240f", 0.62, HUE.units],
    ["SERVICES", "#142724", 0.42, HUE.live],
  ];
  let y = 0;
  for (const [name, body, h, edge] of layers) {
    const plate = solid(slab(hexagon(r), h, 0.06), iron(body, 0.36));
    g.add(put(plate, 0, y, 0));
    const lip = new Mesh(slab(hexagon(r + 0.066), 0.03, 0), glow(edge, 1.9));
    g.add(put(lip, 0, y + h - 0.11, 0));
    const front = lettering(name, "#fff6ec", name.length * 0.27);
    const flat = r * Math.cos(Math.PI / 6);
    // The flat side that faces the camera.
    const a = Math.PI / 3;
    front.position.set(Math.cos(a) * (flat + 0.075), y + h * 0.42, Math.sin(a) * (flat + 0.075));
    front.rotation.y = Math.PI / 2 - a;
    g.add(front);
    y += h + gap;
  }
  g.add(put(sutures(r, 0, 0.62, glow(HUE.thread, 1.3), gap * 0.72), 0, 0.3 + gap + 0.34 + gap / 2, 0));
  const top = y - gap;
  for (let i = 0; i < 6; i++) {
    const a = (Math.PI / 3) * i + Math.PI / 6;
    const zone = new Group();
    zone.add(glass(0.84, 1.2, i === 2 ? HUE.thread : HUE.live, 1, 0.09));
    zone.add(put(cubes(heap(18 + ((i * 11) % 23), 0.2, 0.84), 0.2, candy(HUE.units)), 0, 0.05, 0));
    g.add(put(zone, Math.cos(a) * 1.86, top + 0.28, Math.sin(a) * 1.86));
  }
  g.add(put(cubes(heap(75, 0.2, 1.1), 0.2, candy(HUE.units, 0.8)), 0, top, 0));
  return put(g, 0, -2, 0);
}
/** A secret in a sealed case. */
function vault(hue: string) {
  const g = new Group();
  g.add(solid(slab(hexagon(2.1), 0.5, 0.07), iron("#231a2c", 0.34)));
  g.add(put(new Mesh(slab(hexagon(2.175), 0.04, 0), glow(hue, 1.9)), 0, 0.28, 0));
  g.add(put(glass(1.76, 3.56, hue, 1, 0.1), 0, 0.54, 0));
  g.add(put(solid(slab(hexagon(1.95), 0.36, 0.07), iron("#231a2c", 0.34)), 0, 4.12, 0));
  g.add(put(sutures(1.95, 0, 0.5, glow(HUE.thread, 1.5), 0.34), 0, 4.12, 0));
  const k = key(metal("#f0c063"));
  k.scale.setScalar(0.72);
  k.rotation.set(0, 0.5, 0.35);
  g.add(put(k, -0.3, 3.1, 0));
  return put(g, 0, -2.2, 0);
}
/** A request, signed and sealed. */
function permit(hue: string) {
  const g = new Group();
  const sheet = (m: Material, z: number, turn: number) => {
    const s = new Group();
    const body = solid(slab(roundedRect(3.7, 4.9, 0.32), 0.14, 0.05), m);
    body.rotation.x = Math.PI / 2;
    s.add(body);
    s.position.z = z;
    s.rotation.z = turn;
    return s;
  };
  g.add(sheet(iron("#2a211c", 0.5), -0.55, 0.2), sheet(iron("#3a2f25", 0.5), -0.28, 0.09));
  const front = sheet(bone(), 0, -0.03);
  const ink = new MeshStandardMaterial({ color: "#3b302a", roughness: 0.8 });
  [2.5, 1.9, 2.2, 1.3].forEach((w, i) => front.add(put(block(w, 0.17, 0.06, i ? ink : glow(HUE.thread, 0.75), 0.03), -1.4 + w / 2, 1.75 - i * 0.52, 0.17)));
  const seal = new Group();
  const rim = solid(new CylinderGeometry(1.02, 1.08, 0.26, 40), metal(hue));
  rim.rotation.x = Math.PI / 2;
  seal.add(rim);
  for (let i = 0; i < 24; i++) {
    const a = (Math.PI * 2 * i) / 24;
    seal.add(put(solid(new SphereGeometry(0.15, 14, 12), rim.material as Material), Math.cos(a) * 1.03, Math.sin(a) * 1.03, 0));
  }
  const tick = new Shape();
  tick.moveTo(-0.5, 0.02).lineTo(-0.32, 0.2).lineTo(-0.12, 0).lineTo(0.36, 0.48).lineTo(0.54, 0.3).lineTo(-0.12, -0.36).closePath();
  const mark = solid(slab(tick, 0.16, 0.03), iron("#3a240c", 0.5));
  mark.rotation.x = Math.PI / 2;
  seal.add(put(mark, 0, -0.04, 0.1));
  front.add(put(seal, 0.72, -1.28, 0.3));
  g.add(front);
  g.rotation.set(-0.14, -0.46, 0.06);
  return g;
}
/** A job, the build it started, and the test that build started. */
function nest(hue: string) {
  const g = new Group();
  g.add(solid(slab(hexagon(2.75), 0.34, 0.06), iron("#13211f", 0.36)));
  g.add(put(new Mesh(slab(hexagon(2.82), 0.035, 0), glow(hue, 1.9)), 0, 0.2, 0));
  for (const [r, h, c] of [[2.35, 3.3, hue], [1.62, 2.3, HUE.units], [0.92, 1.35, HUE.thread]] as const) {
    g.add(put(glass(r, h, c, 0.9, 0.055), 0, 0.38 + (2.4 - r) * 0.02, 0));
  }
  g.add(put(cubes(heap(22, 0.27, 0.95), 0.27, candy(HUE.units, 0.6)), 0, 0.4, 0));
  // Budget on its way back to the parent.
  const back = Array.from({ length: 13 }, (_, i) => {
    const t = i / 12;
    return new Vector3(0.5 + t * 3.1, 1.5 + Math.sin(t * Math.PI) * 2.6 + t * -1.2, 0.4 + t * 1.5);
  });
  g.add(cubes(back, 0.22, candy(HUE.units, 1)));
  return put(g, 0, -1.7, 0);
}
/** The system calls: one tile each, and the answered ones lit. */
function tiles(hue: string, lit: boolean[]) {
  const g = new Group();
  const columns = 22;
  const on: Vector3[] = [];
  const off: Vector3[] = [];
  lit.forEach((yes, i) => {
    const [c, r] = [i % columns, Math.floor(i / columns)];
    (yes ? on : off).push(new Vector3((c - columns / 2) * 0.5, yes ? 0.16 + ((i * 37) % 11) * 0.012 : 0, (r - 8) * 0.5));
  });
  const make = (at: Vector3[], m: Material, h: number) => {
    const mesh = new InstancedMesh(new RoundedBoxGeometry(0.41, h, 0.41, 3, 0.06), m, at.length);
    at.forEach((p, i) => mesh.setMatrixAt(i, new Matrix4().makeTranslation(p.x, p.y, p.z)));
    mesh.castShadow = mesh.receiveShadow = true;
    return mesh;
  };
  g.add(make(on, candy(hue, 0.5), 0.4), make(off, iron("#2a2524", 0.5), 0.26));
  return g;
}
/** Seven records, each holding the one before it. */
function chain(hue: string) {
  const g = new Group();
  const n = 7;
  const spots = Array.from({ length: n }, (_, i) => {
    const t = i / (n - 1) - 0.5;
    return new Vector3(t * 9.6, Math.sin(t * 5.4) * 1.05, Math.cos(t * 4) * 1.5 - 0.6);
  });
  spots.forEach((p, i) => {
    const b = new Group();
    const bad = i === 4;
    const edge = bad ? HUE.thread : hue;
    b.add(block(1.06, 1.06, 1.06, iron(bad ? "#3a1812" : "#1b1d31", 0.32), 0.14));
    for (const y of [-0.4, 0.4]) b.add(put(new Mesh(new RoundedBoxGeometry(1.085, 0.035, 1.085, 2, 0.015), glow(edge, 1.9)), 0, y, 0));
    b.add(put(lettering(String(i + 1), "#ffffff", 0.42), 0.06, 0, 0.545));
    b.position.copy(p);
    b.rotation.set(0.1 * (i % 2), -0.26 + i * 0.09, bad ? 0.26 : 0);
    if (bad) b.position.y += 0.34;
    g.add(b);
    if (i) {
      const from = spots[i - 1]!;
      for (const k of [0.36, 0.5, 0.64]) {
        const link = solid(new TorusGeometry(0.2, 0.052, 12, 28), bad || i === 5 ? glow(HUE.thread, 1.1) : metal("#cdd2ee"));
        link.position.lerpVectors(from, p, k);
        link.position.y += (bad || i === 5 ? 0.17 : 0) + 0;
        link.lookAt(p);
        link.rotateY(Math.PI / 2);
        link.rotateX(k === 0.5 ? Math.PI / 2 : 0);
        link.scale.x = 1.35;
        g.add(link);
      }
    }
  });
  return g;
}
/** One definition, three tools. */
function fan(hue: string) {
  const g = new Group();
  const source = new Group();
  source.add(block(1.5, 2.1, 0.5, iron("#12242e", 0.32), 0.18));
  [0.85, 0.6, 0.95, 0.5].forEach((w, i) => source.add(put(block(w, 0.1, 0.05, glow(i ? "#d8f1ff" : hue, i ? 0.55 : 1.5), 0.02), -0.48 + w / 2, 0.62 - i * 0.32, 0.27)));
  g.add(put(source, -2.7, 0, 0));
  const ends: [string, number, Group][] = [
    [HUE.live, 1.75, new Group()],
    [HUE.units, 0, new Group()],
    [HUE.log, -1.75, new Group()],
  ];
  for (const [color, y, end] of ends) {
    for (const off of [-0.1, 0, 0.1]) {
      const curve = new CatmullRomCurve3([
        new Vector3(-1.95, off * 1.6, 0.05),
        new Vector3(-0.9, y * 0.12 + off, 0.1),
        new Vector3(0.6, y * 0.86 + off, 0.1),
        new Vector3(1.75, y + off, 0.05),
      ]);
      g.add(new Mesh(new TubeGeometry(curve, 60, 0.022, 8), glow(color, 1.7)));
    }
    end.add(block(1.5, 1.06, 0.5, iron("#1d1b1f", 0.32), 0.18));
    end.add(put(new Mesh(new RoundedBoxGeometry(1.53, 0.05, 0.53, 2, 0.02), glow(color, 1.6)), 0, -0.36, 0));
    g.add(put(end, 2.6, y, 0));
  }
  const [mcp, cli, rust] = ends.map(([, , e]) => e) as [Group, Group, Group];
  mcp.add(put(lettering("{ }", "#d5fff4", 0.6), 0, 0.08, 0.26));
  cli.add(put(lettering("$ _", "#fff0c9", 0.6), 0, 0.08, 0.26));
  rust.add(put(lettering("fn", "#e3e6ff", 0.42), 0, 0.08, 0.26));
  return g;
}
/** The kernel and the model, side by side, and the one place where they differ. */
function twins(hue: string) {
  const g = new Group();
  const at: Vector3[] = [];
  for (let i = 0; i < 64; i++) at.push(new Vector3((i % 4) - 1.5, (Math.floor(i / 4) % 4) - 1.5, Math.floor(i / 16) - 1.5).multiplyScalar(0.62));
  const odd = 4 * 2 + 1 + 48;
  for (const [x, m] of [[-2.05, candy(hue, 0.3)], [2.05, bone()]] as const) {
    const cube = new Group();
    const rest = at.filter((_, i) => x < 0 || i !== odd);
    cube.add(cubes(rest, 0.5, m));
    if (x > 0) {
      cube.add(put(block(0.5, 0.5, 0.5, glow(HUE.thread, 1.7), 0.08), at[odd]!.x, at[odd]!.y, at[odd]!.z + 0.42));
      const ring = new Mesh(new TorusGeometry(0.62, 0.035, 12, 60), glow(HUE.thread, 1.6));
      cube.add(put(ring, at[odd]!.x, at[odd]!.y, at[odd]!.z + 0.72));
    }
    g.add(put(cube, x, 0, 0));
  }
  for (let i = 0; i < 5; i++) {
    const curve = new CatmullRomCurve3([new Vector3(-0.8, (i - 2) * 0.46, 0.9), new Vector3(0, (i - 2) * 0.52, 1.25), new Vector3(0.8, (i - 2) * 0.46, 0.9)]);
    g.add(new Mesh(new TubeGeometry(curve, 24, 0.014, 6), glow(hue, 1.2)));
  }
  return g;
}
/** Six gates. Work is on the first two, and none has been passed. */
function gates(hue: string) {
  const g = new Group();
  const arch = (lit: number) => {
    const a = new Group();
    const outer = roundedRect(3.3, 4.3, 0.5);
    outer.holes.push(roundedRect(2.6, 3.62, 0.32));
    const frame = solid(slab(outer, 0.42, 0.06), lit ? iron("#2c201d", 0.34) : iron("#211d1d", 0.42));
    frame.rotation.x = 0;
    a.add(frame);
    const path = roundedRect(2.66, 3.68, 0.34).getSpacedPoints(120).map((p) => new Vector3(p.x, 0.46, -p.y));
    a.add(new Mesh(new TubeGeometry(new CatmullRomCurve3(path, true), 260, lit ? 0.036 : 0.016, 8, true), glow(lit ? hue : "#a08f85", lit ? 2.1 : 0.4)));
    return a;
  };
  for (let i = 0; i < 6; i++) {
    const a = arch(i < 2 ? 1 : 0);
    a.children.forEach((c) => (c.rotation.x = Math.PI / 2));
    a.position.set(i * -0.42, 0, 3.4 - i * 2);
    const n = lettering(`G${i}`, i < 2 ? "#ffd9cd" : "#a89f96", 0.3);
    a.add(put(n, 0.03, 1.985, 0.5));
    g.add(a);
  }
  return g;
}

/* ---------- How each is photographed ---------- */
export interface Pose {
  make: (hue: string, lit: boolean[]) => Group;
  hue: string;
  /** Angle around the object, angle above it, and distance. */
  from: [around: number, above: number, away: number];
  floor?: number;
}
export const POSES = {
  keys: { make: keys, hue: HUE.thread, from: [0.42, 0.06, 16.5] },
  stack: { make: (h) => stack(h), hue: HUE.units, from: [0.2, 0.46, 21], floor: -2.1 },
  vault: { make: vault, hue: HUE.violet, from: [0.35, 0.24, 14.5], floor: -2.3 },
  permit: { make: permit, hue: HUE.units, from: [0.1, 0.1, 14] },
  nest: { make: nest, hue: HUE.live, from: [0.35, 0.44, 18], floor: -1.8 },
  tiles: { make: tiles, hue: "#5fd39a", from: [0.55, 0.62, 25] },
  chain: { make: chain, hue: HUE.log, from: [0.24, 0.24, 22] },
  fan: { make: fan, hue: HUE.sky, from: [-0.3, 0.14, 18] },
  twins: { make: twins, hue: HUE.lime, from: [0.3, 0.3, 17] },
  gates: { make: gates, hue: HUE.rose, from: [0.62, 0.17, 19], floor: -2.2 },
} satisfies Record<string, Pose>;
export type Thing = keyof typeof POSES;
export const floorLight = (hue: string) => pool(hue, 16, 0.34);
export { BoxGeometry, Color };
