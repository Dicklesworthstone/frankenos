/** 06. The Linux interface, call by call, and the ladder a program is placed on. */
import { answered, calls, families } from "../facts";
import { icon } from "../icons";
import { escape, repo } from "../layout";
import { due, embed, figure, notes, type Chapter } from "../parts";
import { ref } from "../plan";

const map = `<div class="calls"><div class="calls-top"><label class="calls-find">${icon("search")}<span class="sr">Find a system call</span><input type="search" placeholder="Find a call: open, futex, mmap" autocomplete="off" spellcheck="false" maxlength="30"></label><p data-say aria-live="polite"><b>${answered}</b> of ${calls.length} answered</p><p class="calls-used"><i aria-hidden="true"></i><b data-used>0</b> used by what you ran on this page</p></div><div class="calls-map" data-map>${families
  .map((f) => {
    const list = calls.filter((c) => c.family === f);
    return `<section data-family="${escape(f)}"><h4>${escape(f)} <span>${list.some((c) => c.answered) ? `${list.filter((c) => c.answered).length} of ${list.length}` : list.length}</span></h4><div class="cells"></div></section>`;
  })
  .join("")}</div></div>${embed("calls", calls)}`;

/** Plan §5.4: which parts under a program are FrankenOS's, and which come from Linux. */
type Part = [name: string, whose: "app" | "ours" | "theirs"];
const rungs: [name: string, runs: string, when: string, parts: Part[]][] = [
  ["Native", "Rust programs that call FrankenOS directly", "G1", [["your program", "app"], ["FrankenOS calls", "ours"], ["Nucleus", "ours"]]],
  ["Linux program, Rust libc", "Dynamic programs whose libc calls FrankenLibC covers", "G3", [["your program", "app"], ["FrankenLibC", "ours"], ["Graft", "ours"], ["Nucleus", "ours"]]],
  ["Linux program, its own libc", "Static programs run today, as SQLite does above. Next: git, cargo, python and node from Debian", "running today", [["your program", "app"], ["its glibc or musl", "theirs"], ["Graft", "ours"], ["Nucleus", "ours"]]],
  ["A whole Linux", "Docker, kernel modules, GPU stacks", "G3", [["your program", "app"], ["a Linux image", "theirs"], ["a Linux kernel", "theirs"], ["Vessel microVM", "ours"], ["Nucleus", "ours"]]],
];
const ladder = `<ol class="rungs">${rungs
  .map(
    ([name, runs, when, parts], i) =>
      `<li><header><b>${i}</b>${due(when)}</header><ol class="pile">${parts.map(([p, whose]) => `<li class="p-${whose}">${escape(p)}</li>`).join("")}</ol><h4>${escape(name)}</h4><p>${escape(runs)}</p></li>`,
  )
  .join("")}</ol><p class="pile-key"><span class="p-ours">FrankenOS, in Rust</span><span class="p-theirs">Linux code, inside the zone</span></p>`;

export const linux: Chapter = {
  id: "linux",
  nav: "Linux",
  label: "Compatibility",
  hue: "#5fd39a",
  art: "tiles",
  title: "Your Linux programs, without the *Linux kernel*.",
  thesis: "Agents need their tools just as they are. Graft answers Linux system calls inside the FrankenOS kernel, and a program holds only what its zone was given.",
  facts: [
    [`${answered}<small> of ${calls.length}</small>`, "Linux calls answered"],
    ["2", "architectures, one source"],
  ],
  sections: [
    {
      id: "calls",
      eyebrow: "Call by call",
      title: `${answered} Linux calls, *answered in Rust*.`,
      more: ["Graft in the plan", ref("14")],
      body:
        figure({
          name: "calls",
          todo: "Each filled call gave the answers of a real Linux in every case tried on both. The bright ones were used by the programs you ran above",
          kind: "registry",
          source: "registries/linux_tier0.json",
          body: map,
          foot: "Outlined calls, such as the ones that load kernel modules, are refused on purpose.",
        }) +
        notes([
          ["terminal", "A real executable", `The [disk test](${repo}/blob/main/scripts/test_rel01_e2e.py) loads a static Linux program from ext4. It starts children and talks to them over pipes.`],
          ["network", "Real packets", "The same program sends 300,000 bytes to a TCP peer, and is denied an address it wasn’t given."],
          ["chip", "Two architectures", "The same tests run on x86-64 and Arm64, and check the kernel’s audit records too."],
        ]),
    },
    {
      id: "rungs",
      eyebrow: "Four ways to run",
      title: "Each program gets the *safest rung* that works.",
      more: ["The compatibility ladder", ref("5.4")],
      body: figure({
        name: "rungs",
        still: true,
        todo: "What stands between a program and the hardware on each rung",
        kind: "design",
        source: "plan §5.4",
        body: ladder,
        foot: "The launcher picks the rung, records it, and moves a program up to a microVM when Graft can’t run it. The command you type stays the same.",
      }),
    },
  ],
};
