/** Shapes, materials and light shared by the opening scene and the rendered pictures. */
import {
  BoxGeometry,
  BufferGeometry,
  CanvasTexture,
  CapsuleGeometry,
  Color,
  DoubleSide,
  ExtrudeGeometry,
  Group,
  LinearFilter,
  LineBasicMaterial,
  LineSegments,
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
  Vector3,
  type Material,
  type Texture,
  type WebGLRenderer,
} from "three";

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
/** A solid slab standing on y = 0. */
export function slab(shape: Shape, height: number, bevel = 0.05) {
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

/** Glass that is bright at its edges and nearly clear in the middle. It costs one draw and no second pass. */
export function pane(color: string, strength = 1, base = 0.05) {
  return new ShaderMaterial({
    transparent: true,
    depthWrite: false,
    side: DoubleSide,
    uniforms: { tint: { value: new Color(color) }, strength: { value: strength }, base: { value: base } },
    vertexShader: `varying vec3 n; varying vec3 v; varying float h;
void main(){ vec4 p = modelViewMatrix * vec4(position,1.); n = normalMatrix * normal; v = -p.xyz; h = position.y; gl_Position = projectionMatrix * p; }`,
    fragmentShader: `uniform vec3 tint; uniform float strength; uniform float base; varying vec3 n; varying vec3 v; varying float h;
void main(){ float f = 1. - abs(dot(normalize(n), normalize(v))); float a = base + pow(f, 2.4) * .55; gl_FragColor = vec4(tint * (1. + f * .8), a * strength);
#include <colorspace_fragment>
}`,
  });
}
/** Real refracting glass, for pictures that are rendered once. */
export const crystal = (color: string, thick = 0.8) =>
  new MeshPhysicalMaterial({
    color: new Color(color).lerp(new Color("#ffffff"), 0.72),
    transmission: 1,
    thickness: thick,
    roughness: 0.07,
    ior: 1.42,
    attenuationColor: new Color(color),
    attenuationDistance: 2.6,
    specularIntensity: 1,
    side: DoubleSide,
  });
/** The top and bottom rims of a hexagonal prism, and its six uprights. */
export function hexEdges(r: number, h: number, color: string, opacity = 0.9) {
  const ring = hexagon(r).getSpacedPoints(72);
  const at: Vector3[] = [];
  for (const y of [0, h])
    for (let i = 0; i < ring.length - 1; i++) at.push(new Vector3(ring[i]!.x, y, -ring[i]!.y), new Vector3(ring[i + 1]!.x, y, -ring[i + 1]!.y));
  for (let i = 0; i < 6; i++) {
    const a = (Math.PI / 3) * i + Math.PI / 6;
    const c = [Math.cos(a) * r * 0.957, Math.sin(a) * r * 0.957] as const;
    at.push(new Vector3(c[0], 0, c[1]), new Vector3(c[0], h, c[1]));
  }
  return new LineSegments(new BufferGeometry().setFromPoints(at), new LineBasicMaterial({ color, transparent: true, opacity }));
}

/** Stitches across a horizontal seam that runs around a hexagon at height y. */
export function sutures(r: number, y: number, every: number, material: Material, size = 0.5) {
  const group = new Group();
  const shape = new CapsuleGeometry(size * 0.085, size, 4, 10);
  for (let side = 0; side < 6; side++) {
    const a = (Math.PI / 3) * side;
    const flat = r * Math.cos(Math.PI / 6);
    const length = r * 0.78;
    const count = Math.max(1, Math.round(length / every));
    for (let i = 0; i < count; i++) {
      const t = ((i + 0.5) / count - 0.5) * length;
      const m = new Mesh(shape, material);
      m.position.set(Math.cos(a) * (flat + 0.03) - Math.sin(a) * t, y, Math.sin(a) * (flat + 0.03) + Math.cos(a) * t);
      m.rotation.order = "YXZ";
      m.rotation.set(0, -a, 0);
      m.rotateX(0.42);
      group.add(m);
    }
  }
  return group;
}

/** Letters painted on a surface. */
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
  [...text].forEach((ch, i) => pen.fillText(ch, i * step, c.height / 2));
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
  const c = document.createElement("canvas");
  c.width = c.height = 256;
  const pen = c.getContext("2d")!;
  const g = pen.createRadialGradient(128, 128, 0, 128, 128, 128);
  g.addColorStop(0, "rgb(255 255 255 / 1)");
  g.addColorStop(0.35, "rgb(255 255 255 / .36)");
  g.addColorStop(1, "rgb(255 255 255 / 0)");
  pen.fillStyle = g;
  pen.fillRect(0, 0, 256, 256);
  const m = new Mesh(
    new PlaneGeometry(size, size),
    new MeshBasicMaterial({ map: new CanvasTexture(c), color, transparent: true, opacity: strength, depthWrite: false, blending: 2 }),
  );
  m.rotation.x = -Math.PI / 2;
  return m;
}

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
