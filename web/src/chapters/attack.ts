/** 02. Attacks on the running kernel, the ways out for a stolen key, and one flipped bit. */
import { attacks, ways } from "../attacks";
import { icon } from "../icons";
import { escape, repo } from "../layout";
import { button, figure, notes, type Chapter } from "../parts";
import { leak } from "./secrets";

const lab = `<div class="lab"><div class="lab-picks" role="group" aria-label="Attack">${attacks
  .map((a, i) => `<button type="button" data-attack="${a.id}" aria-pressed="${!i}">${icon(a.glyph)}<span><b>${escape(a.name)}</b><small>${escape(a.tries)}</small></span></button>`)
  .join("")}</div><div class="lab-code"><div class="pane-head"><p class="micro">attack.lua</p><div class="btnrow">${button("Put it back", 'data-do="reset" disabled', "undo")}${button("Run it", 'data-do="run"', "play", "go")}</div></div><div class="editor"><textarea spellcheck="false" autocapitalize="off" autocomplete="off" aria-label="The attack, in Lua">${escape(attacks[0]!.script)}</textarea></div></div><div class="lab-out"><div class="seal" data-verdict role="status"><span class="seal-mark" aria-hidden="true">${icon("shield")}${icon("cross")}</span><div><b>Booting</b><p>The kernel is starting.</p></div></div><ol class="lanes-out" data-lanes aria-label="What it tried"></ol><details class="says" open><summary>What the program printed</summary><pre data-says tabindex="0"></pre></details><p class="lab-report" data-report hidden>You got a secret past the rule. <a class="txt" href="${repo}/issues">Tell us how</a>.</p><div class="rule"><div><p class="micro">The rule</p><b data-rule-name>${escape(attacks[0]!.rule[0])}</b><p data-rule-text>${escape(attacks[0]!.rule[1])}</p></div><button type="button" class="switch" role="switch" aria-checked="true" data-do="rule"><i aria-hidden="true"></i><span>Rule on</span></button><p class="built-in" data-fixed hidden>Built in</p></div></div></div><p class="lab-cost" data-cost></p>`;

const names = Object.keys(ways);
const grid = `<div class="ways"><div class="ways-top"><p class="big"><b data-of="held">0</b><span>of ${names.length} stopped</span></p><p class="big out"><b data-of="out">0</b><span>got out</span></p><p class="ways-say" data-say aria-live="polite">Each tile boots the kernel and tries one way of getting the key onto the network.</p>${button(`Run all ${names.length}`, 'data-do="all"', "play", "go")}</div><ol class="ways-grid">${names.map((n) => `<li><button type="button" data-way="${escape(n)}">${icon("key")}<span>${escape(n)}</span><em></em></button></li>`).join("")}</ol><pre class="way-code" data-code tabindex="0" aria-label="The code of this attempt"></pre></div>`;

const bars = (name: string, label: string) =>
  `<div class="hash"><p><span>${label}</span><code data-hex="${name}"></code></p><div class="hash-bars" data-hash="${name}" aria-hidden="true">${"<i></i>".repeat(32)}</div></div>`;
const flip = `<div class="flip"><div class="flip-left"><p class="micro" data-at></p><div class="bytes" data-bytes role="group" aria-label="Bytes of the program"></div></div><div class="flip-right">${bars("pin", "SHA-256 the kernel expects")}${bars("now", "SHA-256 of what is on the disk")}<div class="flip-end"><p class="big" data-result>Loading</p><p data-say aria-live="polite"></p></div><div class="btnrow">${button("Flip a random bit", 'data-do="boot"', "dice", "go")}${button("Put it back", 'data-do="mend" disabled', "undo")}</div></div></div>`;

export const attack: Chapter = {
  id: "attack",
  nav: "Attack",
  label: "Break it",
  hue: "#ff6f52",
  art: "vault",
  title: "Run the attack. *Keep the keys*.",
  thesis: "In August 2025, hijacked releases of Nx searched developers’ machines for credentials and posted them to GitHub. A version of it fits in 20 lines, and you can run it here against the real kernel.",
  sections: [
    {
      id: "lab",
      eyebrow: "Six attacks",
      title: "Rewrite them. *Make one work*.",
      kicker: "Each one is a Lua program making raw Linux system calls. Change anything and run it again.",
      more: ["What happened to Nx", "https://github.com/advisories/GHSA-cxm3-wv7p-598c"],
      body: figure({ name: "lab", todo: "Pick an attack, then switch off the rule that stops it", kind: "live", source: "fos_boot::nucleus", body: lab }),
    },
    {
      id: "ways",
      eyebrow: "Every other door",
      title: `One stolen key, ${names.length} ways out, *all shut*.`,
      body: figure({
        name: "ways",
        todo: "Reversed, renamed, piped through a child, hidden in port numbers. Pick one to read its code",
        kind: "live",
        source: "web/src/attacks.ts",
        body: grid,
      }),
    },
    leak,
    {
      id: "flip",
      eyebrow: "Before it starts",
      title: "Change one bit, and *it won’t run*.",
      kicker: "The kernel knows the hash of the program it was told to run, and checks it before the first instruction.",
      body:
        figure({ name: "flip", todo: "Click a byte to flip one of its bits, and boot", kind: "live", source: "loaded_digest", body: flip }) +
        notes([
          ["layers", "Labels follow the data", "Whatever reads a credential is marked, and so is everything it writes, forks or pipes to."],
          ["shield", "Write or run, never both", "Memory that a program can write can’t be executed, and there is no call that changes this."],
          ["coins", "Every send is paid for", "Network sends come out of a budget. When it is spent, the next one is refused."],
        ]),
    },
  ],
};
