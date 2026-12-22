/** The home page: the opening, the ten chapters in src/chapters/, and the close. */
import { approvals } from "./chapters/approvals";
import { design } from "./chapters/design";
import { linux } from "./chapters/linux";
import { proof } from "./chapters/proof";
import { record } from "./chapters/record";
import { risk } from "./chapters/risk";
import { secrets } from "./chapters/secrets";
import { status } from "./chapters/status";
import { stopping } from "./chapters/stopping";
import { tools } from "./chapters/tools";
import { answered, calls, campaignOps, packages, thirdParty, unsafeSites } from "./facts";
import { icon, type Icon } from "./icons";
import { escape, mark, repo } from "./layout";
import { button, chapter, evidence, title, type Chapter } from "./parts";
import { words } from "./plan";

const n = (v: number) => v.toLocaleString("en-US");
if (thirdParty) throw Error("The boot image now links a third-party package. Update the page's claim.");

export const chapters: Chapter[] = [risk, design, secrets, approvals, stopping, linux, record, tools, proof, status];
export const homeNav = chapters.map((c) => `<a href="#${c.id}" data-spy="${c.id}" style="--tone:${c.hue}"><i aria-hidden="true"></i>${c.nav}</a>`).join("");

const stats: [glyph: Icon, value: string, label: string, to: string][] = [
  ["layers", String(thirdParty), `outside packages in the boot image, of ${packages}`, "#design"],
  ["bug", String(unsafeSites), "unsafe sites, each with a written reason", "#map"],
  ["terminal", `${answered}<small>/${calls.length}</small>`, "Linux system calls answered", "#linux"],
  ["scale", n(campaignOps), "operations checked against a model", "#proof"],
  ["clock", "0<small>/6</small>", "gates passed. It’s early", "#gates"],
];

const bar = (["free", "held", "spent"] as const).map((k) => `<i class="b-${k}" data-bar="${k}"></i>`).join("");
const key = (["free", "held", "spent"] as const).map((k) => `<li class="b-${k}"><i></i><b data-n="${k}">0</b> ${k === "held" ? "reserved" : k}</li>`).join("");
const opening = (still: (name: string) => string) => `<section class="hero" data-chapter="top" data-fig="machine"><div class="stage"><picture><source media="(min-width: 1000px)" srcset="${still("hero")}"><img src="${still("hero-tall")}" alt="Seven hexagonal glass cells on a layered machine. Gold cubes, each a unit of budget, sit in the middle cell and in the agents’ cells around it." width="1280" height="1280" fetchpriority="high"></picture><canvas aria-hidden="true"></canvas><p class="store" aria-hidden="true"><b></b><span>unassigned</span></p><div class="tagset">${'<button type="button" class="agent-tag" disabled><b></b><span></span></button>'.repeat(6)}</div></div><div class="veil" aria-hidden="true"></div><div class="wrap hero-wrap"><div class="hero-copy"><p class="pill"><span class="pulse" aria-hidden="true"></span>A new operating system in Rust</p><h1 class="d1">${title("Let AI agents run *unattended*.")}</h1><p class="lede">FrankenOS gives each agent root in a sealed zone with its own budget. It can’t read your keys, it needs your yes to push to main, and when you stop it, everything it started stops too.</p><div class="cta"><a class="btn go" href="#risk">See what it prevents${icon("down")}</a><a class="btn" href="/plan/">Read the design</a></div><p class="hero-state">In development. It boots in QEMU on <span class="nb">x86-64</span> and Arm64, and you can’t install it yet.</p></div></div><div class="console"><div class="wrap"><div class="console-top"><p class="console-name">${evidence("live")}<span>Six agents on one budget, run by the kernel’s own code</span></p><div class="btnrow">${button("Overspend", 'data-do="over"', "coins")}${button("Use an old handle", 'data-do="stale" disabled', "key")}${button("Stop all", 'data-do="stop"', "stop", "go")}<button type="button" class="btn sm square" data-do="pause" aria-label="Pause">${icon("pause")}${icon("play")}</button></div></div><div class="console-grid"><div class="ledger"><div class="budget">${bar}</div><ul class="budget-key">${key}<li class="sum"><b data-total>256</b> in all</li></ul></div><ol class="calls-log" data-log aria-hidden="true"></ol></div><p class="sr" aria-live="polite" data-say></p></div></div></section><section class="numbers" aria-label="In numbers"><div class="wrap"><ul class="stats">${stats
  .map(([g, v, l, to]) => `<li><a href="${to}">${icon(g)}<b>${v}</b><span>${escape(l)}</span></a></li>`)
  .join("")}</ul></div></section>`;

/** `still` gives the address of a picture in media/art/. */
export const home = (still: (name: string) => string) =>
  `${opening(still)}${chapters.map((c, i) => chapter(c, i, still(c.art))).join("")}<section class="finale"><div class="art" aria-hidden="true"><img src="${still("hero-tall")}" alt="" width="1280" height="1280" loading="lazy" decoding="async"></div><div class="wrap reveal"><h2 class="d1">${title("Watch it come *alive*.")}</h2><p class="lede">The source, the plan and every open task are public. The plan runs to about ${n(Math.round(words / 1000))},000 words, and says what would make each bet fail.</p><div class="cta"><a class="btn go" href="${repo}">Follow on GitHub${icon("out")}</a><a class="btn" href="/plan/">Read the plan</a></div>${mark}</div></section>`;
