/**
 * Shapes, materials and light shared by the page's scenes and the rendered pictures.
 *
 * Two surfaces never share a plane here, because the depth buffer can't say which is in front and the
 * picture flickers. A glass wall has no floor of its own, a bright line stands off the slab it runs
 * around, and whatever lies on a deck rests on it with its own thickness.
 */
import {
  BoxGeometry,
  BufferGeometry,
  CanvasTexture,
  CapsuleGeometry,
  CatmullRomCurve3,
  Color,
  DoubleSide,
  ExtrudeGeometry,
  Float32BufferAttribute,
  Group,
  LinearFilter,
  Mesh,
  MeshBasicMaterial,
  MeshPhysicalMaterial,
  MeshStandardMaterial,
  PlaneGeometry,
  PMREMGenerator,
  Scene,
  ShaderMaterial,
  Shape,
  SRGBColorSpace,
  TubeGeometry,
  Vector2,
  Vector3,
  type Material,
  type Texture,
  type WebGLRenderer,
} from "three";
import { ShaderPass } from "three/addons/postprocessing/ShaderPass.js";

export const HUE = {
  thread: "#ff6f52",
  live: "#74e0c8",
  units: "#f4c25b",
  log: "#a9b4ff",
  violet: "#c79bff",
  sky: "#6cc8f7",
  lime: "#c8ea6a",
  rose: "#ff8fa8",
  bone: "#efe4d6",
  ink: "#0b090a",
} as const;

/* ---------- Shapes ---------- */
/** The outline of a hexagon with rounded corners. Its flat sides face 0°, 60°, 120° and so on. */
export function hexagon(r: number, round = r * 0.16) {
  const shape = new Shape();
  const at = (i: number) => {
    const a = (Math.PI / 3) * i + Math.PI / 6;
    return [Math.cos(a) * r, Math.sin(a) * r] as const;
  };
  for (let i = 0; i < 6; i++) {
    const [x, y] = at(i);
    const [px, py] = at(i + 5);
    const [nx, ny] = at(i + 1);
    const back = round / r;
    const from = [x + (px - x) * back, y + (py - y) * back] as const;
    const to = [x + (nx - x) * back, y + (ny - y) * back] as const;
    if (i) shape.lineTo(...from);
    else shape.moveTo(...from);
    shape.quadraticCurveTo(x, y, ...to);
  }
  shape.closePath();
  return shape;
}
export function roundedRect(w: number, h: number, r: number) {
  const s = new Shape();
  const [x, y] = [-w / 2, -h / 2];
  s.moveTo(x + r, y);
  s.lineTo(x + w - r, y).quadraticCurveTo(x + w, y, x + w, y + r);
  s.lineTo(x + w, y + h - r).quadraticCurveTo(x + w, y + h, x + w - r, y + h);
  s.lineTo(x + r, y + h).quadraticCurveTo(x, y + h, x, y + h - r);
  s.lineTo(x, y + r).quadraticCurveTo(x, y, x + r, y);
  return s;
}
/** How far a slab's rounded edge reaches past its outline. */
export const BEVEL = 0.06;
/** A solid slab standing on y = 0. */
export function slab(shape: Shape, height: number, bevel = BEVEL) {
  const g = new ExtrudeGeometry(shape, {
    depth: height - 2 * bevel,
    bevelEnabled: bevel > 0,
    bevelSize: bevel,
    bevelThickness: bevel,
    bevelSegments: 4,
    curveSegments: 10,
  });
  g.rotateX(-Math.PI / 2);
  g.translate(0, bevel, 0);
  return g;
}
/**
 * A bright line around a slab. It is the slab's own outline pushed out a little further, so it stands
 * off by the same hair all the way round, corners included.
 */
export function lip(shape: Shape, color: string, power = 2, height = 0.035, bevel = BEVEL) {
  const g = new ExtrudeGeometry(shape, {
    depth: height,
    bevelEnabled: true,
    bevelSize: bevel + 0.012,
    bevelThickness: 0.004,
    bevelSegments: 1,
    curveSegments: 10,
  });
  g.rotateX(-Math.PI / 2);
  return new Mesh(g, glow(color, power));
}
/** Points around a closed outline, without the last one that repeats the first. */
const around = (points: Vector2[]) => (points[0]!.distanceTo(points.at(-1)!) < 1e-6 ? points.slice(0, -1) : points);
/** Upright walls along an outline, one unit high and open at both ends. */
export function wall(shape: Shape) {
  const ring = around(shape.getPoints(8));
  const n = ring.length;
  const at: number[] = [];
  const facing: number[] = [];
  const uv: number[] = [];
  const faces: number[] = [];
  ring.forEach((p, i) => {
    const [a, b] = [ring[(i + n - 1) % n]!, ring[(i + 1) % n]!];
    const out = new Vector2(b.y - a.y, a.x - b.x).normalize();
    for (const y of [0, 1]) {
      at.push(p.x, y, -p.y);
      facing.push(out.x, 0, -out.y);
      uv.push(i / n, y);
    }
    const [j, k] = [i * 2, ((i + 1) % n) * 2];
    faces.push(j, k, j + 1, j + 1, k, k + 1);
  });
  const g = new BufferGeometry();
  g.setAttribute("position", new Float32BufferAttribute(at, 3));
  g.setAttribute("normal", new Float32BufferAttribute(facing, 3));
  g.setAttribute("uv", new Float32BufferAttribute(uv, 2));
  g.setIndex(faces);
  return g;
}
/** A glowing tube along an outline, resting on y = 0. */
export function rim(shape: Shape, thick: number, color: string, power = 1.8) {
  const path = around(shape.getSpacedPoints(120)).map((p) => new Vector3(p.x, thick, -p.y));
  return new Mesh(new TubeGeometry(new CatmullRomCurve3(path, true), 240, thick, 8, true), glow(color, power));
}

/* ---------- Materials ---------- */
export const iron = (color = "#231b1a", rough = 0.42) =>
  new MeshPhysicalMaterial({ color, metalness: 0.55, roughness: rough, clearcoat: 0.5, clearcoatRoughness: 0.35 });
export const bone = () => new MeshPhysicalMaterial({ color: HUE.bone, roughness: 0.42, metalness: 0.02, clearcoat: 0.35, clearcoatRoughness: 0.4 });
export const metal = (color: string) => new MeshPhysicalMaterial({ color, metalness: 0.92, roughness: 0.26, clearcoat: 0.4 });
export const glow = (color: string, power = 1.6) =>
  new MeshStandardMaterial({ color: "#000", emissive: new Color(color), emissiveIntensity: power, roughness: 0.6 });

/** A solid that is lit from inside and still takes light and shade. */
export const candy = (color: string, power = 0.45) =>
  new MeshPhysicalMaterial({ color, emissive: new Color(color), emissiveIntensity: power, roughness: 0.34, metalness: 0, clearcoat: 0.6, clearcoatRoughness: 0.25 });

/**
 * Glass that is bright at its edges and at its foot, and nearly clear in between. It costs one draw and
 * no second pass. It goes on `wall`, which tells each point its share of the height.
 */
export function pane(color: string, strength = 1, base = 0.05) {
  return new ShaderMaterial({
    transparent: true,
    depthWrite: false,
    side: DoubleSide,
    uniforms: { tint: { value: new Color(color) }, strength: { value: strength }, base: { value: base } },
    vertexShader: `varying vec3 n; varying vec3 v; varying float h;
void main(){ vec4 p = modelViewMatrix * vec4(position,1.); n = normalMatrix * normal; v = -p.xyz; h = uv.y; gl_Position = projectionMatrix * p; }`,
    fragmentShader: `uniform vec3 tint; uniform float strength; uniform float base; varying vec3 n; varying vec3 v; varying float h;
void main(){
  float f = 1. - abs(dot(normalize(n), normalize(v)));
  float foot = pow(1. - h, 3.);
  float a = (base + pow(f, 2.6) * .42) * (.55 + .45 * (1. - h)) + foot * .15;
  gl_FragColor = vec4(tint * (1. + f * .7), a * strength);
#include <colorspace_fragment>
}`,
  });
}
/** A hexagonal glass case that stands on y = 0: its walls and a bright rim at each end. */
export function glass(r: number, h: number, color: string, strength = 1, base = 0.07, thick = 0.018 + r * 0.004) {
  const g = new Group();
  const shape = hexagon(r);
  const walls = new Mesh(wall(shape), pane(color, strength, base));
  walls.scale.y = h - thick * 2;
  walls.position.y = thick;
  walls.renderOrder = 2 + r;
  const top = rim(shape, thick, color, 1.7);
  top.position.y = h - thick * 2;
  g.add(walls, rim(shape, thick, color, 1.7), top);
  return g;
}

/**
 * Stitches that hold two slabs of one outline together, lying on their sides around height y. The side
 * that faces the camera keeps its middle free, `named` wide, for the slab's name.
 */
export function sutures(r: number, y: number, every: number, material: Material, size = 0.5, named = 0) {
  const group = new Group();
  const thick = size * 0.085;
  const shape = new CapsuleGeometry(thick, size, 4, 10);
  const out = r * Math.cos(Math.PI / 6) + BEVEL + thick;
  for (let side = 0; side < 6; side++) {
    const a = (Math.PI / 3) * side;
    const length = r * 0.78;
    const count = Math.max(1, Math.round(length / every));
    for (let i = 0; i < count; i++) {
      const t = ((i + 0.5) / count - 0.5) * length;
      if (side === 1 && Math.abs(t) < named / 2) continue;
      const m = new Mesh(shape, material);
      m.position.set(Math.cos(a) * out - Math.sin(a) * t, y, Math.sin(a) * out + Math.cos(a) * t);
      m.rotation.order = "YXZ";
      m.rotation.set(0, -a, 0);
      m.rotateX(0.42);
      group.add(m);
    }
  }
  return group;
}

/** Letters painted on a surface. They go a little in front of it. */
export function lettering(text: string, color: string, width: number, weight = 700, spacing = 0.34) {
  const c = document.createElement("canvas");
  const size = 96;
  const pen = c.getContext("2d")!;
  const font = `${weight} ${size}px "JetBrains Mono", ui-monospace, monospace`;
  pen.font = font;
  const step = size * (0.6 + spacing);
  c.width = Math.ceil(step * text.length);
  c.height = Math.ceil(size * 1.3);
  pen.font = font;
  pen.fillStyle = color;
  pen.textBaseline = "middle";
  // The space that follows the last letter is shared between both ends.
  [...text].forEach((ch, i) => pen.fillText(ch, i * step + (size * spacing) / 2, c.height / 2));
  const map = new CanvasTexture(c);
  map.colorSpace = SRGBColorSpace;
  map.minFilter = LinearFilter;
  map.anisotropy = 8;
  return new Mesh(
    new PlaneGeometry(width, (width * c.height) / c.width),
    new MeshBasicMaterial({ map, transparent: true, depthWrite: false, toneMapped: false }),
  );
}
/** A soft round light on a floor. */
export function pool(color: string, size: number, strength = 0.5) {
  const m = new Mesh(
    new PlaneGeometry(size, size),
    new ShaderMaterial({
      transparent: true,
      depthWrite: false,
      blending: 2,
      uniforms: { tint: { value: new Color(color) }, strength: { value: strength } },
      vertexShader: "varying vec2 at; void main(){ at = uv * 2. - 1.; gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.); }",
      fragmentShader: `uniform vec3 tint; uniform float strength; varying vec2 at;
void main(){ float d = clamp(1. - length(at), 0., 1.); gl_FragColor = vec4(tint * strength * (d * d * .55 + pow(d, 5.) * .6), 1.); }`,
    }),
  );
  m.rotation.x = -Math.PI / 2;
  return m;
}

/* ---------- Light ---------- */
/** The last pass of a picture. A speck of noise, too small to see, keeps slow gradients from falling into bands. */
export const dither = () =>
  new ShaderPass({
    uniforms: { tDiffuse: { value: null } },
    vertexShader: "varying vec2 at; void main(){ at = uv; gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.); }",
    fragmentShader: `uniform sampler2D tDiffuse; varying vec2 at;
float speck(vec2 p){ return fract(sin(dot(p, vec2(12.9898, 78.233))) * 43758.5453); }
void main(){ gl_FragColor = texture2D(tDiffuse, at); gl_FragColor.rgb += (speck(gl_FragCoord.xy) + speck(gl_FragCoord.yx + 31.) - 1.) * 1.5 / 255.; }`,
  });
/** A dark studio with a few soft boxes, for reflections. */
export function studio(renderer: WebGLRenderer, key = "#ffd9c4", fill = "#74e0c8"): Texture {
  const room = new Scene();
  const box = (color: string, power: number, w: number, h: number, x: number, y: number, z: number) => {
    const m = new Mesh(new PlaneGeometry(w, h), new MeshBasicMaterial({ color: new Color(color).multiplyScalar(power), side: DoubleSide }));
    m.position.set(x, y, z);
    m.lookAt(0, 0, 0);
    room.add(m);
  };
  const shell = new Mesh(new BoxGeometry(30, 30, 30), new MeshBasicMaterial({ color: "#0d0a0a", side: DoubleSide }));
  room.add(shell);
  box("#fff4ea", 7, 9, 5, 2, 12, 3);
  box(key, 9, 3, 9, 11, 3, -5);
  box(key, 3.2, 10, 2, -2, 5, 12);
  box(fill, 3.4, 3, 10, -12, 2, -3);
  const pmrem = new PMREMGenerator(renderer);
  const map = pmrem.fromScene(room, 0.03).texture;
  pmrem.dispose();
  return map;
}
