/** 08. The interface compiler, and exit codes an agent can act on. */
import { exitCodes, lease } from "../facts";
import { escape } from "../layout";
import { button, figure, seg, type Chapter } from "../parts";
import { ref } from "../plan";

const nerve = `<div class="nerve"><div class="nerve-in"><div class="pane-head"><p class="micro">lease.nerve</p><div class="btnrow">${button("Break it", 'data-do="break"')}${button("Reset", 'data-do="reset"', "redo")}</div></div><div class="editor"><textarea spellcheck="false" autocapitalize="off" autocomplete="off" aria-label="Interface definition">${escape(lease)}</textarea></div></div><div class="nerve-out"><div class="pane-head">${seg("out", "Generated file", [["mcp", "MCP tools"], ["cli", "Commands"], ["rust", "Rust"]])}<p class="micro" data-size></p></div><pre tabindex="0" aria-label="Generated output"><code></code></pre></div></div>`;

/** What an agent should do, by code. The codes and their names come from the plan's appendix D.2. */
const DO: [what: string, tone: string, next: Record<number, string>][] = [
  ["Carry on", "live", { 0: "Read the result", 10: "Handle the items that failed", 13: "The check ran. Read what it found" }],
  ["Fix the request", "units", { 2: "Use the suggested spelling", 3: "Check the name, or list", 4: "Re-read, then coordinate", 15: "Use the alternative it names" }],
  ["Wait, then ask again", "sky", { 7: "Retry after the stated delay", 8: "Allow more time", 9: "Read the evidence first", 12: "Poll with the command given" }],
  ["Ask someone", "violet", { 5: "Request authority. Retrying won’t help", 6: "Request budget, or do less", 91: "A person has to approve it", 92: "Your authority was narrowed" }],
  ["Stop", "thread", { 11: "It may have happened. Never resend", 14: "A hash didn’t match. Escalate", 16: "It’s a defect. Report it", 93: "Being suspended", 94: "Being ended. Clean up", 95: "Quarantined" }],
];
const listed = DO.flatMap(([, , next]) => Object.keys(next).map(Number));
if (exitCodes.some(([code]) => !listed.includes(code)) || listed.length !== exitCodes.length)
  throw Error("The plan's exit codes changed. Update the grid in chapters/tools.ts.");
const nameOf = new Map(exitCodes);
const exits = `<div class="codes">${DO.map(
  ([what, tone, next]) =>
    `<section class="do-${tone}"><h4>${escape(what)}</h4><ul>${Object.entries(next)
      .map(([code, text]) => `<li><b>${code}</b><div><code>${escape(nameOf.get(Number(code))!)}</code><span>${escape(text)}</span></div></li>`)
      .join("")}</ul></section>`,
).join("")}</div>`;

export const tools: Chapter = {
  id: "tools",
  nav: "Tools",
  label: "Interfaces for agents",
  hue: "#6cc8f7",
  art: "fan",
  title: "Describe a tool once, *call it* three ways.",
  thesis: "Each FrankenOS service is defined once in a small language called Nerve. The compiler writes the MCP tool, the command and the Rust binding from it, with the same errors and the same rules for retrying.",
  sections: [
    {
      id: "nerve",
      eyebrow: "The interface compiler",
      title: "One definition in, *three interfaces* out.",
      more: ["Nerve in the plan", ref("23.2")],
      body: figure({ name: "tools", todo: "This is the real definition of file leases. Edit it and it recompiles", kind: "live", source: "nervec", body: nerve }),
    },
    {
      id: "exits",
      eyebrow: "Exit codes",
      title: "The code says *what to do next*.",
      kicker: "An agent reads errors literally, so every command shares one dictionary, sorted here by the right reaction.",
      more: ["The whole reply format", ref("appendix-d")],
      body: figure({ name: "codes", still: true, todo: `All ${exitCodes.length} codes`, kind: "design", source: "plan D.2", body: exits }),
    },
  ],
};
