/** 01. The kernel running in the page, with three programs to type at. */
import type { Program } from "../client/machine";
import { guest } from "../facts";
import type { Shelf } from "../figures/rig";
import { icon } from "../icons";
import { escape } from "../layout";
import { button, embed, figure, notes, seg, type Chapter } from "../parts";
import { queries, songs, tour } from "../programs";

const SHELF: Record<Exclude<Program, "lab">, Shelf> = {
  sqlite: {
    prompt: "sqlite>",
    opening: [".import --csv /data/quakes.csv quakes", ".mode table", queries[0]!.type, queries[1]!.type],
    lines: queries,
    setup: { args: ["-init", "/dev/null", "-vfs", "unix-none", "/data/quakes.db"] },
  },
  lua: { prompt: ">", opening: [songs[1]!.type], lines: songs, setup: { args: ["-i"] } },
  console: { prompt: "fos>", opening: [tour[0]!.type, tour[1]!.type], lines: tour, setup: { args: ["console"] } },
};
const about: [id: string, tab: string, text: string][] = [
  ["sqlite", "SQLite", `SQLite 3.55, with every earthquake of magnitude 7 or more since 1900. Your queries run against a journaled database on the kernel’s own ext4 disk.`],
  ["lua", "Lua", "Lua 5.4.7 at its usual prompt. It allocates, prints and opens files through Linux system calls that FrankenOS answers."],
  ["console", "Console", "FrankenOS’s own console. Start services, watch their budget move, reboot, and read the audit log that came through."],
];
const meters: [id: string, label: string][] = [
  ["ran", "instructions"],
  ["calls", "system calls"],
  ["processes", "processes"],
  ["blocks", "disk blocks written"],
  ["records", "audit records"],
];
const labels: [id: string, text: string][] = [["kernel", "FrankenOS kernel"], ["disk", "ext4 disk"], ["wire", "network"], ["log", "audit log"]];
const rig = `<div class="rig"><div class="rig-view"><canvas aria-hidden="true"></canvas><div class="rig-labels" aria-hidden="true">${labels.map(([id, text]) => `<b data-label="${id}">${text}${id === "disk" ? "<i class=\"was-read\"></i><span class=\"was\">read</span><i class=\"was-written\"></i><span class=\"was\">written</span>" : ""}</b>`).join("")}${"<b data-seat hidden></b>".repeat(5)}</div></div><ol class="ticker" data-ticker aria-hidden="true"></ol><div class="rig-term"><div class="rig-bar"><span class="lamp" data-state>off</span>${seg("program", "Program", about.map(([id, tab]) => [id, tab]))}${`<button type="button" class="btn sm square" data-do="again" aria-label="Boot it again" title="Boot it again">${icon("redo")}</button>`}</div>${about
  .map(([id, , text]) => `<p class="rig-what" data-of="${id}"${id === "sqlite" ? "" : " hidden"}>${escape(text)}</p>`)
  .join("")}<div class="screen" data-screen role="log" aria-label="The program’s output" tabindex="0"></div><form autocomplete="off"><label><span data-prompt>sqlite&gt;</span><span class="editor"><input type="text" aria-label="Type a line to the program" autocapitalize="off" autocorrect="off" spellcheck="false" enterkeyhint="send" maxlength="900"></span></label></form><div class="chips" data-chips></div></div><dl class="meters">${meters.map(([id, label]) => `<div><dt>${label}</dt><dd data-meter="${id}">0</dd></div>`).join("")}</dl></div>${embed("programs", SHELF)}`;

export const boot: Chapter = {
  id: "boot",
  nav: "Boot",
  label: "Boot it",
  hue: "#f4c25b",
  title: "A whole operating system, *in this tab*.",
  thesis: "This is the FrankenOS kernel, compiled to WebAssembly. It checks a program’s hash, loads it from an ext4 disk and answers its Linux system calls. There is no server behind it.",
  facts: [
    [`${Math.round(guest.kernel / 1000)}<small> KB</small>`, "kernel and computer"],
    ["3", "programs to type at"],
    [String(guest.quakes.toLocaleString("en-US")), "real earthquakes on disk"],
  ],
  sections: [
    {
      id: "run",
      eyebrow: "Running now",
      title: "SQLite and Lua, on *a new kernel*.",
      kicker: "Type at them, or press a button. Every light is something the program asked the kernel for.",
      body:
        figure({ name: "rig", todo: "Pick a program and type", kind: "live", source: "fos_boot::nucleus", body: rig }) +
        notes([
          ["layers", "The kernel is the real one", "The same Rust source boots on x86-64 and Arm64 in QEMU. The page compiles it for WebAssembly and changes none of it."],
          ["chip", "The computer is simulated", "An Arm64 processor, a disk and a network card, written in Rust for this page, stand in for hardware."],
          ["terminal", "The programs are ordinary", "SQLite and Lua are built from their published source as static Linux programs. They think this is Linux."],
        ]),
    },
  ],
};
