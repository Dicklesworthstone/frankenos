/** 03. Labels on what an agent has read. */
import { icon, type Icon } from "../icons";
import { escape } from "../layout";
import { button, figure, notes, type Chapter } from "../parts";
import { ref } from "../plan";

const pick = (attr: string, value: string, glyph: Icon, name: string, detail: string, state = "") =>
  `<button type="button" class="node" data-${attr}="${value}"${attr === "read" ? ' aria-pressed="false"' : ""}>${icon(glyph)}<span><b>${escape(name)}</b><small>${escape(detail)}</small></span>${state}</button>`;
const body = `<div class="flow"><svg class="wires" aria-hidden="true"></svg><div class="col"><p class="micro">It reads</p>${pick("read", "repo", "code", "Your repository", "private source code")}${pick("read", "web", "globe", "A web page", "text a stranger wrote")}${pick("read", "secret", "key", "An API key", "from the keychain")}</div><div class="who"><div class="who-face">${icon("agent")}</div><b>The agent</b><dl><div><dt>Holding</dt><dd data-of="conf">nothing private</dd></div><div><dt>Trusted like</dt><dd data-of="integrity">an agent</dd></div><div><dt>Outside text</dt><dd data-of="taint">none</dd></div></dl>${button("New agent", 'data-do="new"', "redo")}</div><div class="col"><p class="micro">It sends to</p>${(
  [
    ["web", "globe", "Any website", "takes public data only"],
    ["staging", "branch", "The staging branch", "takes code, no secrets"],
    ["main", "shield", "The main branch", "no secrets, no outside text"],
  ] as const
)
  .map(([v, g, name, detail]) => pick("send", v, g, name, detail, '<em class="verdict">open</em>'))
  .join("")}</div></div><div class="flow-foot">${button("Run the attack", 'data-do="attack"', "play", "go")}<p data-say aria-live="polite">Pick something for the agent to read. Then try to send.</p></div>`;

export const secrets: Chapter = {
  id: "secrets",
  nav: "Secrets",
  label: "Information flow",
  hue: "#c79bff",
  art: "vault",
  title: "What it reads decides where it can *send*.",
  thesis: "A model can’t reliably tell a stranger’s instructions from yours. So the kernel labels what an agent reads, and every destination says which labels it accepts.",
  sections: [
    {
      id: "leak",
      eyebrow: "Try the attack",
      title: "Try to *leak* the repository.",
      more: ["Labels in the plan", ref("22.6")],
      body:
        figure({
          name: "secrets",
          todo: "Choose what the agent reads, then pick a destination",
          kind: "live",
          source: "fos-nucleus-region::labels",
          body,
          foot: "The rules for these three destinations were written for this page. The engine applying them is the one the kernel asks before a network send or a file write.",
        }) +
        notes([
          ["layers", "Labels only accumulate", "Reading can close a destination and never opens one. To start clean, start a new agent."],
          ["search", "Nobody has to spot the trick", "The upload is refused because of what the agent holds, whatever the page said."],
          ["key", "Keys can stay outside", `For most work a [broker](${ref("22.7")}) holds the credential, and the agent never sees it.`],
        ]),
    },
  ],
};
