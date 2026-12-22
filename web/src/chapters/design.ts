/** 09. The layers, the crates in them, and three operations traced through them. */
import { crates, packages, thirdParty, unsafeSites, type Crate } from "../facts";
import { icon } from "../icons";
import { escape } from "../layout";
import { button, embed, figure, seg, type Chapter } from "../parts";
import { ref } from "../plan";
import { checks } from "./proof";

const n = (v: number) => v.toLocaleString("en-US");
const sum = (list: Crate[]) => list.reduce((a, c) => a + c.lines, 0);

interface Layer {
  id: string;
  name: string;
  what: string;
  holds: string[];
  crates: Crate[];
  state: string;
  hue: string;
}
const layers: Layer[] = [
  { id: "zones", name: "Zones", what: "Where agents and Linux programs run. A zone sees only what it was given: no shared root, no list of everyone’s processes.", holds: ["agent", "dev", "net-facing", "operator", "microVM"], crates: [], state: "One zone boots today. Many side by side come next.", hue: "#f2ece4" },
  { id: "services", name: "Services", what: "Everything with a policy, a protocol or a file format. Each is an ordinary process with a list of permissions, and restarts without a reboot.", holds: ["Warden policy", "Witness log", "Atlas queries", "Depot packages", "files", "network", "drivers"], crates: [...crates.services, ...crates.drivers], state: "Running today on the system you have. Moving onto the kernel next.", hue: "#74e0c8" },
  { id: "nucleus", name: "Nucleus", what: "The kernel proper, in safe Rust. It holds the mechanisms that nothing may go around.", holds: ["regions", "budgets", "capabilities", "labels", "scheduler", "memory", "Graft"], crates: crates.nucleus, state: "Boots in QEMU on x86-64 and Arm64", hue: "#f4c25b" },
  { id: "frame", name: "Frame", what: "The only layer that touches raw memory and hardware. Every unsafe site in it has a row in a ledger, with the reason it is sound.", holds: ["boot", "page tables", "traps", "context switch", "interrupts", "timers", "PCI"], crates: crates.frame, state: "Boots in QEMU on x86-64 and Arm64", hue: "#ff6f52" },
];
const stack = `<div class="layers"><div class="slabs" role="group" aria-label="Layers">${layers
  .map((l, i) => `<button type="button" data-layer="${l.id}" aria-pressed="${l.id === "frame"}" style="--hue:${l.hue};--i:${i}"><b>${l.name}</b><span>${l.holds.map((h) => `<i>${escape(h)}</i>`).join("")}</span></button>`)
  .join("")}<p class="metal">x86-64 and Arm64 hardware</p></div><div class="layer-panels">${layers
  .map((l) => {
    const sites = l.crates.reduce((a, c) => a + c.unsafe.length, 0);
    const most = Math.max(...l.crates.map((c) => c.lines));
    return `<div class="layer" data-panel="${l.id}" style="--hue:${l.hue}"${l.id === "frame" ? "" : " hidden"}><h4>${l.name}</h4><p>${escape(l.what)}</p>${
      l.crates.length
        ? `<dl class="nums"><div><dt>lines of Rust</dt><dd>${n(sum(l.crates))}</dd></div><div><dt>crates</dt><dd>${l.crates.length}</dd></div><div${sites ? ' class="hot"' : ""}><dt>unsafe sites</dt><dd>${sites}</dd></div></dl><ul class="bars">${l.crates
            .map((c) => `<li><code>${c.name}</code><i style="--w:${((c.lines / most) * 100).toFixed(1)}%"></i><span>${n(c.lines)}</span>${sites ? `<em>${c.unsafe.length || ""}</em>` : ""}</li>`)
            .join("")}</ul>${sites ? '<p class="bars-key"><span>lines</span><em>unsafe</em></p>' : ""}`
        : `<ul class="cases"><li>${icon("agent")}<b>agent</b><span>root inside, a branch of your repository, a budget</span></li><li>${icon("terminal")}<b>dev</b><span>your own shell in a Linux image</span></li><li>${icon("globe")}<b>net-facing</b><span>may listen, can’t see workspaces</span></li><li>${icon("shield")}<b>operator</b><span>the one that can approve</span></li><li>${icon("chip")}<b>microVM</b><span>a whole Linux, for what Graft can’t run</span></li></ul>`
    }<p class="state">${escape(l.state)}</p></div>`;
  })
  .join("")}</div></div>`;

/* ---------- Three operations ---------- */
type Hop = [from: number, to: number, text: string, note: string, kind?: "ok" | "wait" | "log"];
interface Trip {
  id: string;
  name: string;
  lanes: [string, string, string, string, string];
  hops: Hop[];
}
const trips: Trip[] = [
  {
    id: "push",
    name: "Push a branch",
    lanes: ["Agent’s zone", "Broker", "Warden", "Witness", "Code host"],
    hops: [
      [0, 1, "git push", "The zone has no route to the network. It has a route to the broker."],
      [1, 2, "main at 4f1c2e?", "The broker reads the push and asks for a decision on that branch and commit."],
      [2, 1, "one permit", "A standing grant can cover staging. Main waits for you. A permit works once.", "ok"],
      [1, 3, "write the intent", "Nothing is sent until this is on disk.", "log"],
      [1, 4, "push, with the key", "The broker adds a credential the zone never saw."],
      [4, 1, "accepted", "If no reply comes, the outcome is recorded as unknown and isn’t retried blindly.", "ok"],
      [1, 3, "write the receipt", "What happened now sits next to what was intended.", "log"],
      [1, 0, "exit 0", "To the agent’s git it was an ordinary push.", "ok"],
    ],
  },
  {
    id: "read",
    name: "Read a file",
    lanes: ["cargo", "Graft", "Page cache", "ffsd", "blockd"],
    hops: [
      [0, 1, "read(fd, buf, n)", "An unmodified Linux program makes an ordinary system call."],
      [1, 2, "cached?", "Graft looks the file up in the zone’s own table and asks for the range."],
      [2, 0, "yes: the bytes", "On a hit the call ends here, and no other process has run.", "ok"],
      [2, 3, "no: fetch it", "The request belongs to the caller’s region and is charged to its budget.", "wait"],
      [3, 4, "read these blocks", "The filesystem is a service. It turns a range of a file into blocks."],
      [4, 2, "pages arrive", "If the caller was stopped in the meantime, the pages just stay in the cache."],
      [2, 0, "the bytes", "The thread resumes.", "ok"],
    ],
  },
  {
    id: "stop",
    name: "Stop a swarm",
    lanes: ["You", "Swarm", "Its agents", "Kernel", "Witness"],
    hops: [
      [0, 1, "fos swarm stop", "One command, for one region."],
      [1, 2, "cancel", "It reaches every agent, and everything each of them started."],
      [2, 3, "clean up", "Each gets a small budget of its own to finish in.", "wait"],
      [3, 2, "time’s up", "Whatever is still running is ended."],
      [2, 3, "0 left", "Handles are closed, memory is unmapped, open requests are settled once.", "ok"],
      [3, 1, "unspent budget", "What they didn’t use goes back to the parent."],
      [3, 4, "closed, with accounts", "The closing record says what was spent.", "log"],
    ],
  },
];
const trip = (t: Trip) =>
  `<div class="trip" data-trip="${t.id}"${t === trips[0] ? "" : " hidden"}><ol class="lanes" aria-hidden="true">${t.lanes.map((l) => `<li>${escape(l)}</li>`).join("")}</ol><ol class="hops">${t.hops
    .map(([a, b, text, note, kind]) => {
      const [lo, hi] = [Math.min(a, b), Math.max(a, b)];
      return `<li class="${a < b ? "east" : "west"}${kind ? ` k-${kind}` : ""}${hi > 2 && lo > 0 ? " late" : ""}" style="--a:${lo};--b:${hi}"><p class="hop"><span>${escape(t.lanes[a]!)} <i aria-label="to">→</i> ${escape(t.lanes[b]!)}</span><b>${escape(text)}</b></p><p class="hop-note">${escape(note)}</p></li>`;
    })
    .join("")}</ol></div>`;
const life = `<div class="life"><div class="life-top">${seg("trip", "Operation", trips.map((t) => [t.id, t.name]))}${button("Play", 'data-do="play"', "play")}</div>${trips.map(trip).join("")}</div>${embed("trips", trips.map((t) => t.hops.length))}`;

export const design: Chapter = {
  id: "design",
  nav: "Inside",
  label: "The machine",
  hue: "#c8ea6a",
  art: "stack",
  title: "Unsafe code lives in *one layer*.",
  thesis: "Hardware access is confined to Frame. The kernel above it is safe Rust, checked step by step against a second implementation, and the boot image holds nobody else’s code.",
  facts: [
    [String(unsafeSites), "unsafe sites, all in Frame"],
    [n(sum(crates.frame) + sum(crates.nucleus)), "lines in Frame and Nucleus"],
    [`${thirdParty} of ${packages}`, "boot-image packages from outside"],
  ],
  sections: [
    {
      id: "layers",
      eyebrow: "The layers",
      title: "Four layers, *pulled apart*.",
      more: ["The architecture in the plan", ref("5")],
      body: figure({ name: "layers", todo: "Pick a layer to see what it holds and how big it is", kind: "registry", source: "crates/", body: stack, foot: "Line counts include tests." }),
    },
    {
      id: "life",
      eyebrow: "Follow one operation",
      title: "Who is asked, and *in what order*.",
      more: ["Five operations, end to end", ref("5.8")],
      body: figure({ name: "life", todo: "Pick an operation and follow it across the system", kind: "design", source: "plan §5.8", body: life }),
    },
    ...checks,
  ],
};
