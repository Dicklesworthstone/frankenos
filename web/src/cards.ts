/**
 * What is on each share card: the home page, the plan, and every section of the plan. Each section has its
 * own headline, line and picture. src/share.ts draws them, and the build uses the headline as alt text.
 */
import { entries, words, type Entry } from "./plan";
import { HUE } from "./scene/kit";
import type { Thing } from "./scene/objects";

export interface Card {
  id: string;
  /** Beside the brand, such as §22. */
  tag: string;
  eyebrow: string;
  /** With the words in the accent color between asterisks. */
  title: string;
  line: string;
  hue: string;
  thing: Thing | "machine";
  /** Turns the camera: around, above, closer. */
  turn: [number, number, number];
  /** At the foot, after the address. */
  foot: string;
  /** Something the kernel is asked, and its answer. */
  proof?: [asked: string, answer: string, meaning: string];
}

/** One color for each part of the plan. */
const PART: Record<string, string> = {
  Overview: HUE.thread,
  "Part I": HUE.units,
  "Part II": "#ffa05c",
  "Part III": HUE.sky,
  "Part IV": "#5fd39a",
  "Part V": HUE.log,
  "Part VI": HUE.violet,
  "Part VII": HUE.live,
  "Part VIII": HUE.lime,
  Appendices: HUE.rose,
};
/** The number that stands behind a section on the plan's pages: 22, or D for an appendix. */
export const numeral = (label: string) => label.match(/^§(\d+)$/)?.[1] ?? label.match(/^Appendix (\w)$/)?.[1] ?? "";
type Row = [title: string, line: string, thing: Card["thing"], turn?: Card["turn"]];
const SECTIONS: Record<string, Row> = {
  introduction: ["How to *read* the plan.", "Where to start, and how the document marks what was observed, what is a target and what is a bet.", "machine", [0.5, 0, 1]],
  "0": ["Eight *bets*.", "Why agents need a new kernel, and the eight ideas this one is built on.", "nest", [-0.3, 0, 1]],
  "1": ["Who it’s *for*.", "The people, the agents, and the workflows the design has to serve.", "keys", [-0.2, 0.05, 1]],
  "2": ["What it will *never* do.", "Fourteen constraints that bind every line of code.", "vault", [0.25, 0, 1]],
  "3": ["What we *stand on*.", "The Rust projects FrankenOS builds on, and what each one brings to the kernel.", "stack", [0.35, -0.08, 1]],
  "4": ["What others *tried*.", "The research systems behind each idea: what they showed, and what we take from them.", "chain", [0.12, 0.12, 1]],
  "5": ["The *architecture*.", "The whole system in one picture, the key decisions, and five operations end to end.", "machine", [-0.35, 0, 1]],
  "6": ["*Frame*: where unsafe lives.", "Boot, page tables, interrupts, and a ledger row for every unsafe site.", "stack", [-0.25, 0.05, 1]],
  "7": ["*Nucleus*: the object model.", "Capabilities, regions, obligations and budgets, enforced on every call.", "nest", [0.3, 0.05, 1]],
  "8": ["Who runs *next*.", "Per-CPU queues, three lanes, no global lock, and time charged to a budget.", "gates", [-0.1, 0.05, 1]],
  "9": ["*Memory* without one big lock.", "Address spaces, page faults, the page cache, and the pager protocol.", "tiles", [-0.35, 0, 1]],
  "10": ["Calls, channels, *outcomes*.", "How programs reach the kernel and each other, down to the error they get back.", "fan", [0.25, 0.06, 1]],
  "11": ["*Drivers* in Rust.", "The driver model, the hardware in order of support, and how each one is tested.", "tiles", [0.3, 0.1, 1]],
  "12": ["*Vessel*: small virtual machines.", "A real Linux kernel in a microVM, for the software Graft can’t run.", "vault", [-0.3, 0.05, 1]],
  "13": ["A new *TCP/IP stack*.", "A shard per core, sockets in the kernel, and a broker in front of the network.", "fan", [-0.35, 0.05, 1]],
  "14": ["*Graft*: Linux programs, unmodified.", "System calls, signals, fork and /proc, answered by a kernel that isn’t Linux.", "tiles", [0, 0, 1]],
  "15": ["A C library in *Rust*.", "FrankenLibC and its loader, brought in one binary at a time.", "twins", [0.25, 0.05, 1]],
  "16": ["*Debian* inside a zone.", "Images, package managers, compilers and coding agents, each in a sealed root.", "nest", [-0.45, 0.1, 1]],
  "17": ["*Native* Rust programs.", "How a Rust program becomes a FrankenOS process, and what restarts it when it fails.", "stack", [0.15, 0.1, 1]],
  "18": ["From write to *disk*.", "Block service, VFS, filesystem servers, and the campaign of crashes that tests them.", "stack", [-0.4, 0, 1]],
  "19": ["A *branch* for every agent.", "Work in a copy of the tree, compare it, then promote it or throw it away.", "twins", [-0.2, 0.05, 1]],
  "20": ["The log, and *asking* it.", "Witness records what happened. Atlas answers questions in SQL and can be rebuilt.", "chain", [0, 0.04, 1]],
  "21": ["Updates you can *undo*.", "Packages by content hash, two system slots, and settings changed as transactions.", "gates", [0.15, 0.08, 1]],
  "22": ["What it *defends* against.", "Zones, labels, permits and approvals, with the threat model they answer.", "vault", [0, 0, 1]],
  "23": ["Agents as *kernel principals*.", "Mail, leases, workspaces, memory and budgets, as parts of the system.", "machine", [0.9, 0, 1]],
  "24": ["A *terminal* that survives.", "Glyphs, input, terminal emulation, and sessions that outlast a disconnect.", "fan", [-0.15, 0.1, 1]],
  "25": ["Documents, graphics, *sound*.", "Fonts, documents, 3D and audio, and the compositor planned for G4.", "twins", [0.05, 0.12, 1]],
  "26": ["Git, Python, Node, *Rust*.", "Which tools are native, which run in a zone, and how work spreads over machines.", "tiles", [0.15, -0.1, 1]],
  "27": ["*Inference* on your machine.", "A local model service with budgets and routing, and the data engines beside it.", "nest", [0.1, 0.12, 1]],
  "28": ["Every project, *placed*.", "What FrankenOS does with each project in the suite.", "stack", [0.05, 0.02, 1]],
  "29": ["Earning the *claim*.", "A simulator, a reference model, planted bugs, and three possible verdicts.", "twins", [0, 0, 1]],
  "30": ["An *admissible* number.", "How speed will be measured, against what, and the thresholds for version 1.0.", "gates", [-0.25, 0.1, 1]],
  "31": ["A system that *explains itself*.", "Traces, decision records, crash capture, and fos doctor.", "fan", [0.1, 0, 1]],
  "32": ["Which code may *enter*.", "The crate map, the dependency rules, and how images are built and released.", "permit", [-0.25, 0.05, 1]],
  "33": ["Six *gates*.", "Every task, what it depends on, and the critical path to each gate.", "gates", [0, 0, 1]],
  "34": ["Every bet has a *test*.", "The risks, the early signs to watch for, and the result that settles each bet.", "keys", [0.3, 0.1, 1]],
  "35": ["*Open* questions.", "The decisions still ahead. Each has a default, so none of them holds up the work.", "vault", [0.1, 0, 1]],
  "36": ["How the plan was *checked*.", "The review rounds, the checks between them, and what they changed.", "permit", [0.2, 0.05, 1]],
  "appendix-a": ["The *native ABI*.", "Object types, rights, signals, calls, ring structures and outcome codes.", "stack", [0.5, 0.05, 1]],
  "appendix-b": ["Linux, call by *call*.", "Which calls belong to which tier, and the ones refused by design.", "tiles", [-0.2, 0.12, 1]],
  "appendix-c": ["The *invariants*.", "Each has an exact statement, a mechanism and a checker.", "chain", [-0.1, 0.08, 1]],
  "appendix-d": ["What agents *read back*.", "The reply envelope, exit codes, permits and receipts, field by field.", "fan", [0, 0.05, 1]],
  "appendix-e": ["The *glossary*.", "Every term, as the plan uses it.", "nest", [0, 0, 1]],
  "appendix-f": ["The *sources*.", "The public work the design draws on.", "permit", [0, 0, 1]],
};

const sections = entries.map((e): Card => {
  const row = SECTIONS[e.id];
  if (!row) throw Error(`src/cards.ts has no share card for ${e.label}, ${e.title}`);
  const [part, name] = e.group.split(" · ") as [string, string?];
  const hue = PART[part];
  if (!hue) throw Error(`src/cards.ts has no color for ${part}`);
  return { id: `plan-${e.id}`, tag: e.label, eyebrow: name ?? "The FrankenOS plan", title: row[0], line: row[1], thing: row[2], turn: row[3] ?? [0, 0, 1], hue, foot: `${e.words.toLocaleString("en-US")} words` };
});
export const cards: Card[] = [
  {
    id: "home",
    tag: "",
    eyebrow: "A new operating system in Rust",
    title: "Let AI agents run *unattended*.",
    line: "Every agent gets root in a sealed zone. Your keys stay on the machine.",
    hue: HUE.thread,
    thing: "machine",
    turn: [0, 0, 1],
    foot: "boots in your browser",
    proof: ["send(api_key)", "EACCES", "refused by the kernel"],
  },
  {
    id: "plan",
    tag: "The plan",
    eyebrow: "The FrankenOS plan",
    title: "The *whole design*.",
    line: `${entries.length - 1} sections and appendices, about ${Math.round(words / 1000)},000 words: every layer, every rule, and the test for each.`,
    hue: HUE.units,
    thing: "stack",
    turn: [0, 0, 1],
    foot: "read it online",
  },
  ...sections,
];
/** A section's color and one-line summary are the same on its page, in the library and on its share card. */
export const cardOf = (e: Entry) => cards.find((c) => c.id === `plan-${e.id}`)!;
/** What a card says, for people who can't see it. */
export const alt = (c: Card) => `${c.title.replaceAll("*", "")} ${c.line}`;
