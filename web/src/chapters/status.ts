/** 10. What runs today, the six milestones, and how to join in. */
import { gateWork } from "../facts";
import { paint } from "../highlight";
import { icon, type Icon } from "../icons";
import { escape, repo } from "../layout";
import { copy, figure, type Chapter } from "../parts";
import { ref } from "../plan";

const n = (v: number) => v.toLocaleString("en-US");
const board: [kind: string, name: string, where: string, glyph: Icon, items: [glyph: Icon, name: string, text: string][]][] = [
  [
    "boot",
    "The kernel, today",
    "in QEMU, and in this tab",
    "play",
    [
      ["chip", "Boots x86-64 and Arm64", "through UEFI, from one source"],
      ["terminal", "Runs Linux programs", "files, child processes, pipes, timers, TCP"],
      ["redo", "Restarts a failed service", "after taking back all it held"],
      ["shield", "Judges every send", "with labels and policy, before a packet exists"],
      ["key", "Refuses a changed program", "one flipped bit is enough"],
    ],
  ],
  [
    "host",
    "The service layer, today",
    "on the system you already have",
    "play",
    [
      ["folder", "File leases", "that refuse overlapping claims"],
      ["send", "Mail between agents", "never delivered twice"],
      ["branch", "Workspaces", "to fork, compare, promote or discard"],
      ["search", "Lookup of a lost reply", "instead of a second attempt"],
      ["log", "A hash-chained log", "with reports of use and of non-use"],
    ],
  ],
  [
    "next",
    "Next",
    "on the way to version 1.0",
    "right",
    [
      ["terminal", "A Debian zone", "with git, cargo, python and node"],
      ["branch", "The git broker", "holds the key and makes the push"],
      ["layers", "More processor cores", "for one program’s threads"],
      ["undo", "Session undo", "puts back what an agent changed"],
      ["chip", "The installer", "for your own computer"],
    ],
  ],
];
const today = `<div class="board">${board
  .map(
    ([kind, name, where, g, items]) =>
      `<section class="t-${kind}"><header>${icon(g)}<div><h4>${name}</h4><p>${where}</p></div></header><ul>${items.map(([i, what, text]) => `<li>${icon(i)}<div><b>${escape(what)}</b><span>${escape(text)}</span></div></li>`).join("")}</ul></section>`,
  )
  .join("")}</div>`;

const gates: [id: string, name: string, text: string][] = [
  ["G0", "Spark", "The simulator, the model and the kernel’s object code agree. Both architectures boot."],
  ["G1", "First Breath", "Static Linux programs, an ext4 root and TCP. The services run beside a real swarm for two weeks."],
  ["G2", "Stitched", "A Debian zone runs apt, cargo, git, python and node. SSH in. Undo a session. Build itself."],
  ["G3", "Alive", "Swarms on virtual machines and one real computer, inside its security and speed limits."],
  ["G4", "Awake", "A graphical desktop, browsers, and the native filesystem as root."],
  ["G5", "Unbound", "Apple Silicon hardware, and work that moves when a machine disappears."],
];
const closed = [...gateWork.values()].reduce((a, g) => a + g.closed, 0);
const track = `<ol class="track-gates">${gates
  .map(([id, name, text]) => {
    const work = gateWork.get(id)!;
    // A milestone is drawn once a fifth of its work is done.
    const done = work.closed / work.all;
    const share = done > 0.2 ? done : 0;
    return `<li${share ? ' class="on"' : ""} style="--p:${share.toFixed(4)}"><svg viewBox="0 0 100 100" aria-hidden="true"><path class="ring" pathLength="1" d="M50 6 88.100 28v44L50 94 11.900 72V28z"/><path class="ring fill" pathLength="1" stroke-dasharray="${share.toFixed(4)} 1" d="M50 6 88.100 28v44L50 94 11.900 72V28z"/></svg><b>${id}</b><div><h4>${name}</h4><p class="tasks">${share ?`<strong>${n(work.closed)}</strong> tasks done` : id === "G2" ? "up next" : id === "G3" ? "version 1.0" : "after 1.0"}</p><p>${escape(text)}</p></div></li>`;
  })
  .join("")}</ol>`;

/* ---------- Try it ---------- */
const lab = ["git clone " + repo, "cd frankenos", "cargo run --locked --offline -p fos-lab"];
const story: [glyph: Icon, text: string][] = [
  ["coins", "A parent has 12 units and gives a helper 5"],
  ["agent", "The helper spends 2 and reserves 1 more"],
  ["stop", "The parent cancels just as the helper commits"],
  ["search", "The trace shows who won, who paid, and what happens to a stale handle"],
];
const tryit = `<div class="tryit reveal"><div class="shell"><div class="pane-head"><p class="micro">needs git and rustup</p><button type="button" class="copybtn" data-copy="${escape(lab.join("\n"))}">Copy</button></div><pre tabindex="0">${lab.map((l) => `<span>${paint(l, "sh")}</span>`).join("\n")}</pre></div><ol class="story">${story.map(([g, t]) => `<li>${icon(g)}<span>${escape(t)}</span></li>`).join("")}</ol></div>`;

const faq: [q: string, a: string][] = [
  ["Is the demo on this page real?", `Yes. The kernel under SQLite, Lua and the attacks is the one in the repository, compiled to WebAssembly. The processor, disk and network card beneath it are [simulated in Rust](${repo}/tree/main/web/engine). Nothing is sent to a server.`],
  ["How do I run it myself?", `In this tab, or in QEMU [from the source](${repo}#boot-the-guest-console). Installing on your own computer arrives with version 1.0, milestone G3.`],
  ["Is it a Linux distribution?", `No. The kernel is new and shares no code with Linux. Linux programs run through [Graft](${ref("14")}), FrankenOS’s own implementation of the Linux system calls.`],
  ["Will Claude Code or Codex run on it?", "Yes, that is what milestone G2 is for: agents from at least two vendors, unmodified, each finishing a model request from inside a Debian zone."],
  ["Why write a kernel for this?", `Budgets, lifetimes and permissions have to hold for a program that is trying to get around them, so they belong below it. [The longer answer](${ref("0.5")}) is in the plan.`],
  ["What’s the license?", `MIT with a rider that grants no rights to OpenAI or Anthropic. The [full text](${repo}/blob/main/LICENSE) is in the repository.`],
];
const questions = `<div class="faq reveal">${faq.map(([q, a]) => `<details><summary>${escape(q)}</summary><p>${copy(a)}</p></details>`).join("")}</div>`;

export const status: Chapter = {
  id: "status",
  nav: "Roadmap",
  label: "What’s here, what’s next",
  hue: "#ffa05c",
  art: "gates",
  title: "Running today. *More every week*.",
  thesis: "The kernel boots and runs Linux programs. The services run beside your agents on the system you have now. The roadmap brings the two together, and every task on it is public.",
  facts: [
    [n(closed), "tasks done"],
    ["6", "milestones"],
    ["G3", "is version 1.0"],
  ],
  sections: [
    { id: "today", eyebrow: "Working now", title: "Two halves, and *what joins them*.", body: `<div class="reveal">${today}</div>` },
    {
      id: "gates",
      eyebrow: "Six milestones",
      title: "Each one is something it *can do*.",
      more: ["Read the criteria", ref("33.2")],
      body: figure({ name: "gates", still: true, todo: "What each milestone brings, and the tasks closed so far", kind: "registry", source: ".beads/issues.jsonl", body: track }),
    },
    {
      id: "try",
      eyebrow: "On your machine",
      title: "Start with one *race*.",
      kicker: "The simulator needs only a Rust toolchain. It settles one small question and prints every step.",
      more: ["Or boot the kernel in QEMU", `${repo}#boot-the-guest-console`],
      body: tryit,
    },
    { id: "questions", eyebrow: "Questions", title: "Questions, *answered*.", body: questions },
  ],
};
