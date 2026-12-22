/** The page src/art.ts opens in Chrome to photograph the scenes. It is not part of the site. */
import { ACESFilmicToneMapping, Color, DirectionalLight, HemisphereLight, PCFSoftShadowMap, PerspectiveCamera, Scene, Vector2, WebGLRenderer } from "three";
import { EffectComposer } from "three/addons/postprocessing/EffectComposer.js";
import { OutputPass } from "three/addons/postprocessing/OutputPass.js";
import { RenderPass } from "three/addons/postprocessing/RenderPass.js";
import { UnrealBloomPass } from "three/addons/postprocessing/UnrealBloomPass.js";
import { dither, HUE, studio } from "./kit";
import { floorLight, POSES, type Pose, type Thing } from "./objects";
import { world, type Picture, type View } from "./world";

export interface Shot {
  thing: Thing;
  w: number;
  h: number;
  hue?: string;
  /** Turns the camera from the object's usual view. */
  turn?: [around: number, above: number, zoom: number];
  /** Where the object's middle stands in the frame, from -1 to 1. */
  at?: [x: number, y: number];
}
/** The machine of the opening, at one moment. */
export interface Moment {
  w: number;
  h: number;
  view: View;
  /** The camera's clock, which decides the angle. */
  sway?: number;
}
declare global {
  interface Window {
    shoot(shot: Shot, lit: boolean[]): string;
    machine(moment: Moment): string;
  }
}

const canvas = document.querySelector("canvas")!;
const renderer = new WebGLRenderer({ canvas, antialias: true, preserveDrawingBuffer: true });
renderer.toneMapping = ACESFilmicToneMapping;
renderer.shadowMap.enabled = true;
renderer.shadowMap.type = PCFSoftShadowMap;

window.shoot = ({ thing, w, h, hue, turn = [0, 0, 1], at = [0, 0] }, lit) => {
  const pose: Pose = POSES[thing];
  const tint = hue ?? pose.hue;
  renderer.setSize(w, h, false);
  const scene = new Scene();
  scene.background = new Color("#000");
  scene.environment = studio(renderer, "#ffd9c4", tint);
  scene.environmentIntensity = 0.85;
  scene.add(pose.make(tint, lit));
  if (pose.floor !== undefined) {
    const f = floorLight(tint);
    f.position.y = pose.floor;
    scene.add(f);
  }
  const key = new DirectionalLight("#fff1e4", 2.6);
  key.position.set(5, 9, 6);
  key.castShadow = true;
  key.shadow.mapSize.set(4096, 4096);
  key.shadow.radius = 5;
  Object.assign(key.shadow.camera, { left: -9, right: 9, top: 9, bottom: -9, near: 1, far: 30 });
  const rim = new DirectionalLight(tint, 3.4);
  rim.position.set(-7, 3, -6);
  const under = new HemisphereLight("#241b1a", HUE.thread, 0.9);
  scene.add(key, rim, under);

  const [around, above, away] = pose.from;
  const camera = new PerspectiveCamera(24, w / h, 0.1, 80);
  const [a, e, d] = [around + turn[0], above + turn[1], away / turn[2]];
  camera.position.set(Math.sin(a) * Math.cos(e) * d, Math.sin(e) * d, Math.cos(a) * Math.cos(e) * d);
  camera.lookAt(0, 0, 0);
  // Moves the picture inside its frame without changing the view of the object.
  camera.setViewOffset(w, h, (-at[0] * w) / 2, (at[1] * h) / 2, w, h);

  const composer = new EffectComposer(renderer);
  composer.setSize(w, h);
  composer.addPass(new RenderPass(scene, camera));
  composer.addPass(new UnrealBloomPass(new Vector2(w, h), 0.34, 0.7, 0.74));
  composer.addPass(new OutputPass());
  composer.addPass(dither());
  composer.renderTarget1.samples = composer.renderTarget2.samples = 8;
  composer.render();
  const data = canvas.toDataURL("image/png");
  composer.dispose();
  return data;
};

const BUDGET = 256;
const cells: Picture["cells"] = [
  { mood: "live", free: 21, held: 6 },
  { mood: "live", free: 13, held: 0, child: 8 },
  { mood: "live", free: 27, held: 5 },
  { mood: "stopping", free: 9, held: 4 },
  { mood: "live", free: 15, held: 6, child: 7 },
  { mood: "live", free: 24, held: 0 },
];
let scene: { canvas: HTMLCanvasElement; world: ReturnType<typeof world> } | undefined;
window.machine = ({ w, h, view, sway = 0 }) => {
  if (!scene) {
    const own = document.createElement("canvas");
    scene = { canvas: own, world: world(own, BUDGET, true) };
    const spent = 38;
    const given = cells.reduce((n, c) => n + c.free + c.held + (c.child ?? 0), 0);
    scene.world.show({ pool: BUDGET - spent - given, spent, cells }, 0, true);
    scene.world.resize(64, 64, 1, view);
    for (let i = 0; i < 120; i++) scene.world.draw(i * 50, sway);
  }
  scene.world.resize(w, h, 1, view);
  scene.world.draw(9000, sway);
  // Read in the same task as the drawing, before the browser clears the canvas.
  return scene.canvas.toDataURL("image/png");
};
document.documentElement.dataset.ready = "";
