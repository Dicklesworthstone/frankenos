/** 04. Effect classes, and pushes judged by the policy engine. */
import { icon, type Icon } from "../icons";
import { escape } from "../layout";
import { button, figure, seg, type Chapter } from "../parts";
import { ref } from "../plan";

const classes: [id: string, name: string, needs: string, glyph: Icon, examples: string[]][] = [
  ["R0", "Only reads", "Goes ahead", "search", ["Open a file in its zone", "List its own processes", "Query its own history"]],
  ["R1", "Can be undone", "Goes ahead", "undo", ["Edit or delete in its branch", "Install a package", "Run git reset --hard", "Call its model provider"]],
  ["R2", "Can be made good", "Needs a standing grant", "scale", ["Merge its branch into shared work", "Change a system setting", "Push to private staging"]],
  ["R3", "Can’t be taken back", "Needs a yes to that action", "shield", ["Push to main", "Publish a package", "Send a message", "Make a payment"]],
];
const ladder = `<ol class="ladder">${classes
  .map(
    ([id, name, needs, g, examples], i) =>
      `<li style="--i:${i}"><div class="rise"><b>${id}</b>${icon(g)}</div><h4>${escape(name)}</h4><p>${escape(needs)}</p><ul>${examples.map((e) => `<li>${escape(e)}</li>`).join("")}</ul></li>`,
  )
  .join("")}</ol>`;

const stages: [id: string, name: string, glyph: Icon][] = [
  ["ask", "Ask", "agent"],
  ["decide", "Decide", "scale"],
  ["write", "Write it down", "pen"],
  ["send", "Send", "send"],
  ["receipt", "Receipt", "receipt"],
];
const desk = `<ol class="pipe" data-pipe>${stages.map(([id, name, g]) => `<li data-stage="${id}"><span>${icon(g)}</span><b>${name}</b><em></em></li>`).join("")}</ol><div class="desk"><div class="desk-ask"><p class="micro">The agent asks to push</p><div class="field"><span>Branch</span>${seg("ref", "Branch", [["staging", "staging"], ["main", "main"]])}</div><div class="field"><span>Commit</span>${seg("commit", "Commit", [["1", "4f1c2e"], ["2", "9be07a"]])}</div><div class="field"><span>Network</span>${seg("lost", "Network", [["no", "works"], ["yes", "drops the reply"]])}</div><div class="btnrow">${button("Push", 'data-do="push"', "right", "go")}${button("Approve this push", 'data-do="approve"', "check")}</div></div><div class="desk-log"><div class="desk-counts"><p><b data-of="arrived">0</b> reached the remote</p><p><b data-of="left">3</b> staging pushes left in the grant</p></div><ol data-log aria-live="polite"><li class="empty">Nothing asked for yet. You have allowed three pushes to staging, and none to main.</li></ol></div><div class="desk-try"><p class="micro">Or try</p><div class="chips">${(
  [
    ["main", "Push to main unasked"],
    ["swap", "Approve one commit, push another"],
    ["lost", "Lose the reply, then retry"],
    ["audit", "Push while the log is failing"],
  ] as const
)
  .map(([v, t]) => `<button type="button" class="chip" data-play="${v}">${t}</button>`)
  .join("")}</div></div></div>`;

export const approvals: Chapter = {
  id: "approvals",
  nav: "Approvals",
  label: "Actions with consequences",
  hue: "#f4c25b",
  art: "permit",
  title: "A push to main needs *your yes*.",
  thesis: "Actions are sorted by how hard they are to take back. The agent works freely where everything can be undone, and asks where it can’t.",
  sections: [
    {
      id: "classes",
      eyebrow: "Four kinds of action",
      title: "What goes ahead, and *what waits*.",
      more: ["Effect classes in the plan", ref("22.5")],
      body: figure({ name: "ladder", still: true, todo: "The harder it is to take back, the more it needs", kind: "design", source: "plan §22.5", body: ladder }),
    },
    {
      id: "push",
      eyebrow: "Be the agent",
      title: "An approval fits *one commit*.",
      kicker: "You have granted three pushes to staging. See how far that gets it.",
      body: figure({
        name: "approvals",
        todo: "Push something, and watch how far it gets",
        kind: "live",
        source: "fos-nucleus-region::warden",
        body: desk,
        foot: "Warden, the policy engine, decides these in your browser. The remote is a counter on this page. Publishing through a real git broker is due at G2.",
      }),
    },
  ],
};
