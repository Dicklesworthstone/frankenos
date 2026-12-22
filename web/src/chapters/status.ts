/** 10. What runs, what doesn't, the six gates, and how to try it. */
import { gateWork } from "../facts";
import { icon, type Icon } from "../icons";
import { escape, repo } from "../layout";
import { copy, figure, type Chapter } from "../parts";
import { ref } from "../plan";

const n = (v: number) => v.toLocaleString("en-US");
const board: [kind: string, name: string, where: string, glyph: Icon, items: [glyph: Icon, name: string, text: string][]][] = [
  [
    "boot",
    "The kernel",
    "in QEMU, on x86-64 and Arm64",
    "play",
    [
      ["chip", "Boots", "through UEFI, and runs programs in user mode"],
      ["terminal", "Runs a static Linux program", "files, child processes, pipes, timers, TCP"],
      ["redo", "Restarts a failed service", "after taking back all it held"],
      ["shield", "Asks before sending", "labels and policy, before network sends and file writes"],
      ["key", "Refuses a changed program", "one different byte is enough"],
    ],
  ],
  [
    "host",
    "The service layer",
    "as ordinary programs on an existing system",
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
    "not",
    "Not yet",
    "designed, and in some cases modeled",
    "clock",
    [
      ["chip", "A real computer", "the installer refuses real disks"],
      ["terminal", "git, cargo, python and node", "with Debian packages, in a zone"],
      ["layers", "Several processor cores", "for one program’s threads"],
      ["branch", "A real git broker", "that holds the key and makes the push"],
      ["clock", "Any speed measurement", "every number in the plan is a target"],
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
  ["G3", "Alive", "Version 1.0. Swarms on virtual machines and one real computer, inside its security and speed limits."],
  ["G4", "Awake", "A graphical desktop, browsers, and the native filesystem as root."],
  ["G5", "Unbound", "Apple Silicon hardware, and work that moves when a machine disappears."],
];
const track = `<ol class="track-gates">${gates
  .map(([id, name, text]) => {
    const { closed, all } = gateWork.get(id)!;
    const share = closed / all;
    return `<li${share > 0.2 ? ' class="on"' : ""} style="--p:${share.toFixed(4)}"><svg viewBox="0 0 100 100" aria-hidden="true"><path class="ring" pathLength="1" d="M50 6 88.100 28v44L50 94 11.900 72V28z"/><path class="ring fill" pathLength="1" stroke-dasharray="${share.toFixed(4)} 1" d="M50 6 88.100 28v44L50 94 11.900 72V28z"/></svg><b>${id}</b><div><h4>${name}</h4><p class="tasks"><strong>${n(closed)}</strong> of ${n(all)} tasks closed</p><p>${escape(text)}</p></div></li>`;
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
const tryit = `<div class="tryit reveal"><div class="shell"><div class="pane-head"><p class="micro">needs git and rustup</p><button type="button" class="copybtn" data-copy="${escape(lab.join("\n"))}">Copy</button></div><pre tabindex="0">${lab.map((l) => `<span>${escape(l)}</span>`).join("\n")}</pre></div><ol class="story">${story.map(([g, t]) => `<li>${icon(g)}<span>${escape(t)}</span></li>`).join("")}</ol></div>`;

const faq: [q: string, a: string][] = [
  ["Can I install it?", "No. It boots in QEMU, and the installer refuses real disks. Version 1.0 is gate G3, and the plan gives no date for it."],
  ["Is it a Linux distribution?", `No. The kernel is new and shares no code with Linux. Linux programs run through [Graft](${ref("14")}), FrankenOS’s own implementation of the Linux system calls.`],
  ["Will Claude Code or Codex run on it?", "Unmodified, in a Debian zone, at G2. That gate can’t pass until at least two vendors’ agents complete a model request from inside a zone."],
  ["How fast is it?", `Nobody knows. Nothing has been measured, and every speed in the plan is a target. G1 requires [benchmarks against Linux](${ref("30")}), published whatever they say.`],
  ["What should I use until then?", "A virtual machine per agent, or a container under gVisor, with no credentials inside and pushes going through a separate account you review."],
  ["Why write a kernel for this?", `Budgets, lifetimes and permissions have to hold for a program that is trying to get around them, so they belong below it. The service layer runs on Linux too, but an agent on Linux can go around it. [The longer answer](${ref("0.5")}) is in the plan.`],
  ["What’s the license?", `MIT with a rider that grants no rights to OpenAI or Anthropic. The [full text](${repo}/blob/main/LICENSE) is in the repository.`],
];
const questions = `<div class="faq reveal">${faq.map(([q, a]) => `<details><summary>${escape(q)}</summary><p>${copy(a)}</p></details>`).join("")}</div>`;

export const status: Chapter = {
  id: "status",
  nav: "Status",
  label: "Where it stands",
  hue: "#ff8fa8",
  art: "gates",
  title: "Early, and *no gate* passed yet.",
  thesis: "The kernel and the service layer both run, separately. Neither is ready for your work, and nothing here has a release date.",
  sections: [
    { id: "today", eyebrow: "What runs today", title: "Two halves, *not yet joined*.", body: `<div class="reveal">${today}</div>` },
    {
      id: "gates",
      eyebrow: "The six gates",
      title: "Each one is a list of things that *must work*.",
      more: ["Read the gate criteria", ref("33.2")],
      body: figure({
        name: "gates",
        still: true,
        todo: "Work items closed, by the gate that needs them",
        kind: "registry",
        source: ".beads/issues.jsonl",
        body: track,
        foot: "Closing every task isn’t passing. A gate passes when its scenarios run from end to end, and a scenario that didn’t run blocks it.",
      }),
    },
    {
      id: "try",
      eyebrow: "Try it",
      title: "Start with one *race*.",
      kicker: "The simulator needs only a Rust toolchain. It settles one small question and prints every step.",
      more: ["Or boot the kernel in QEMU", `${repo}#boot-the-guest-console`],
      body: tryit,
    },
    { id: "questions", eyebrow: "Questions", title: "Asked *often*.", body: questions },
  ],
};
