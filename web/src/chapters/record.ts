/** 07. A recorded console session, and the hash chain it left on disk. */
import { escape } from "../layout";
import { button, embed, figure, type Chapter } from "../parts";
import { ref } from "../plan";
import { banner, records, run, session } from "../session";

const replay = `<div class="replay"><ol class="steps">${session
  .map((s, i) => `<li><button type="button" data-step="${i}"${i ? "" : ' aria-current="step"'}><code>${escape(s.cmd)}</code><span>${escape(s.note)}</span></button></li>`)
  .join("")}</ol><div class="term" tabindex="0" role="region" aria-label="Recorded console session"><pre class="term-head">${banner.map(escape).join("\n")}</pre>${session
  .map((s, i) => `<div class="turn" data-turn="${i}"><p><i>fos&gt;</i> ${escape(s.cmd)}</p><pre>${s.out.map(escape).join("\n")}</pre></div>`)
  .join("")}</div></div><div class="replay-foot"><p class="micro" data-at></p>${button("Next command", 'data-do="next"', "right", "go")}</div>`;

const chain = `<ol class="chain">${records
  .map(
    (r) =>
      `<li data-seq="${r.seq}"><span class="seq">${r.seq}</span><p class="what">${escape(r.what)}</p><input type="text" value="${escape(r.target)}" maxlength="16" autocomplete="off" autocapitalize="off" spellcheck="false" aria-label="Record ${r.seq}: ${escape(r.what)}"><dl><div><dt>hash now</dt><dd><code class="now">${r.hash}</code></dd></div><div><dt>on its disk</dt><dd><code class="disk">${r.hash}</code></dd></div></dl></li>`,
  )
  .join("")}</ol><div class="chain-foot">${button("Put it back", 'data-do="reset" disabled', "redo")}<p data-say aria-live="polite">All seven hashes match the ones the kernel wrote to its disk.</p></div>${embed("records", records.map(({ seq, kind, target, hash }) => ({ seq, kind, target, hash })))}`;

export const record: Chapter = {
  id: "record",
  nav: "Record",
  label: "Evidence",
  hue: "#a9b4ff",
  art: "chain",
  title: "A log that shows *tampering*.",
  thesis: "Actions and decisions go into Witness, which is only ever added to. Atlas answers questions from it, including how things stood at an earlier point.",
  sections: [
    {
      id: "session",
      eyebrow: "At the kernel’s prompt",
      title: "Follow a service through *a restart*.",
      more: ["Boot it yourself", "#try"],
      body: figure({
        name: "console",
        todo: "Ten commands typed at the real console, with its replies",
        kind: "recorded",
        source: `${run.id} · ${run.date}`,
        body: replay,
      }),
    },
    {
      id: "chain",
      eyebrow: "The seven records it left",
      title: "Now *change the past*.",
      more: ["Witness in the plan", ref("20")],
      body: figure({
        name: "chain",
        todo: "Edit any name, and see which hashes stop matching",
        kind: "live",
        source: "SHA-256 chain",
        body: chain,
        foot: "A chain can’t show that the newest records were cut off the end. For that, a copy of the latest hash has to be kept somewhere else.",
      }),
    },
  ],
};
