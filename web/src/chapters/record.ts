/** 07. The audit log the visitor's own programs left, and one session with the same log on two processors. */
import { paint } from "../highlight";
import { button, embed, figure, notes, type Chapter } from "../parts";
import { escape } from "../layout";
import { ref } from "../plan";
import { records, run, session } from "../session";

const ALLOW = 1;
const chain = `<p class="micro chain-from" data-from>From a console session on ${run.date}</p><ol class="chain" data-list></ol><div class="chain-foot">${button("Put it back", 'data-do="reset" disabled', "redo")}<p data-say aria-live="polite">Change any name.</p></div>${embed(
  "records",
  records.map((r) => ({ ...r, decision: ALLOW, outcome: 0 })),
)}`;

/** What the page types, and the records that both machines write for it. The last record is Atlas's own query. */
const compared = records.filter((r) => r.kind === 2);
const commands = session.map((s) => s.cmd).filter((c) => !/^(run|witness|atlas)/.test(c));
const twice = `<div class="twice"><div class="twice-ends"><p><b>x86-64</b><span>QEMU, ${run.date}</span></p><p class="twice-typed">${commands.map((c) => `<code>${paint(c, "sh")}</code>`).join("")}</p><p><b>Arm64</b><span>this tab, just now</span></p></div><ol>${compared
  .map((r) => `<li data-row><code>${r.hash}</code><span><b>${escape(r.what)}</b><i aria-hidden="true"></i></span><code class="mine">················</code></li>`)
  .join("")}</ol><div class="chain-foot">${button("Run it again", 'data-do="run"', "redo")}<p data-say aria-live="polite">The page types the same commands at its own kernel.</p></div></div>${embed("session", { commands, records: compared })}`;

export const record: Chapter = {
  id: "record",
  nav: "Record",
  label: "Evidence",
  hue: "#a9b4ff",
  art: "chain",
  title: "It writes down *what you did*.",
  thesis: "Decisions go into Witness, a log the kernel only adds to. Each record carries the hash of the one before, so nobody can quietly rewrite the past. You have already left one.",
  sections: [
    {
      id: "chain",
      eyebrow: "Your own audit log",
      title: "Now try to *change the past*.",
      more: ["Witness in the plan", ref("20")],
      body:
        figure({ name: "chain", todo: "These records came off the virtual disk. Edit any name", kind: "live", source: "SHA-256 chain", body: chain }) +
        notes([
          ["log", "Decisions, with reasons", "A refusal is written down just like a success, with what was asked and the answer."],
          ["search", "Ask how it was", "Atlas answers questions from the log, including how things stood after any earlier record."],
          ["redo", "It outlives a reboot", "Type `reboot` and then `witness` in the FrankenOS console above. The records are still there."],
        ]),
    },
    {
      id: "session",
      eyebrow: "Two processors",
      title: "Same commands, *same history*.",
      kicker: "The recording was made on an x86-64 kernel. Your tab runs an Arm64 one. Given the same commands they write the same log, down to the last hash.",
      body: figure({ name: "console", todo: "Your hashes arrive on the right", kind: "live", source: run.id, body: twice }),
    },
  ],
};
