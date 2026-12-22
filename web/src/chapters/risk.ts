/** 01. What an agent on an ordinary account can reach, and eight ways that goes wrong. */
import { icon, type Icon } from "../icons";
import { escape } from "../layout";
import { due, embed, figure, seg, type Chapter } from "../parts";
import { ref } from "../plan";

/** open: nothing in the way. yours: depends on what you set up. ruled: goes through a check. none: not reachable. */
export type Reach = "open" | "yours" | "ruled" | "none";
type Cell = [reach: Reach, why: string];
export interface Asset {
  id: string;
  glyph: Icon;
  name: string;
  cells: [linux: Cell, box: Cell, vm: Cell, fos: Cell];
}
const given = "If you pass one in, it has the whole key.";
export const places: [id: string, name: string][] = [["linux", "Your account"], ["box", "Container"], ["vm", "Its own VM"], ["fos", "FrankenOS"]];
export const assets: Asset[] = [
  { id: "ssh", glyph: "key", name: "SSH keys", cells: [["open", "In your home directory, readable by anything you run."], ["yours", given], ["yours", given], ["ruled", "A broker signs with the key. The zone never holds it."]] },
  { id: "cloud", glyph: "cloud", name: "Cloud logins", cells: [["open", "Your CLI’s saved login works for it too."], ["yours", given], ["yours", given], ["ruled", "A broker makes the request. The zone never holds the token."]] },
  { id: "cookies", glyph: "cookie", name: "Browser cookies", cells: [["open", "Files in your home directory."], ["none", "Not mounted, unless you mount them."], ["none", "Not in the VM."], ["none", "Not in the zone."]] },
  { id: "repos", glyph: "folder", name: "Your repositories", cells: [["open", "All of them, uncommitted work included."], ["yours", "Whatever you mount, it can rewrite."], ["yours", "Whatever you copy in."], ["ruled", "A branch of the one it was given. Undo puts it back."]] },
  { id: "main", glyph: "branch", name: "Pushing to main", cells: [["open", "Your push rights are its push rights."], ["yours", "Up to the token you give it and the rules on your code host."], ["yours", "Up to the token you give it and the rules on your code host."], ["ruled", "Waits for your approval of that exact commit."]] },
  { id: "peers", glyph: "people", name: "Other agents’ files", cells: [["open", "Same user, same files."], ["none", "Separate filesystems."], ["none", "Separate disks."], ["none", "Separate zones."]] },
  { id: "web", glyph: "globe", name: "Any website", cells: [["open", "Anywhere, with anything it has read."], ["open", "Open by default. A proxy can limit hosts, but can’t see what the agent has read."], ["open", "Open by default. A proxy can limit hosts, but can’t see what the agent has read."], ["ruled", "Only hosts you allow, and only if they accept what it has read."]] },
  { id: "lan", glyph: "network", name: "Your local network", cells: [["open", "Printers, routers, the database on port 5432."], ["open", "Usually reachable through the bridge."], ["open", "Usually reachable through NAT."], ["ruled", "Closed until you name an address."]] },
  { id: "cpu", glyph: "chip", name: "Memory and CPU", cells: [["open", "One runaway build slows everything."], ["yours", "If you set limits on each one."], ["ruled", "The VM’s size is the limit."], ["ruled", "A budget. Its helpers are paid out of it."]] },
  { id: "kernel", glyph: "layers", name: "The host’s kernel", cells: [["open", "Every system call of a kernel written in C."], ["open", "Shared with the host, unless you add a sandbox such as gVisor."], ["none", "It has a kernel of its own."], ["ruled", "Shared, but in safe Rust above one small layer."]] },
  { id: "trail", glyph: "log", name: "Its audit trail", cells: [["open", "Shell history and logs it can edit."], ["yours", "Logs kept inside are its to edit."], ["yours", "Logs kept inside are its to edit."], ["none", "Kept outside the zone, and only ever added to."]] },
  { id: "after", glyph: "ghost", name: "Life after a stop", cells: [["open", "Children detach and keep running."], ["none", "Stopping the container ends them."], ["none", "Stopping the VM ends them."], ["none", "The kernel won’t report it closed while anything is left."]] },
];
export const KEY: Record<Reach, string> = { open: "Wide open", yours: "Up to you", ruled: "Checked each time", none: "Out of reach" };

const reach = `<div class="reach"><div class="reach-map"><svg viewBox="0 0 640 600" aria-hidden="true"></svg></div><div class="reach-side">${seg("place", "Where the agent runs", places)}<ul class="counts" aria-live="polite">${(Object.keys(KEY) as Reach[]).map((k) => `<li class="r-${k}"><b data-n="${k}">0</b><span>${KEY[k]}</span></li>`).join("")}</ul><table class="matrix"><thead><tr><th scope="col"><span class="sr">What the agent could reach</span></th>${places.map(([id, name]) => `<th scope="col" data-col="${id}"><span>${name}</span></th>`).join("")}</tr></thead><tbody>${assets
  .map(
    (a) =>
      `<tr data-row="${a.id}"><th scope="row"><button type="button">${icon(a.glyph)}${escape(a.name)}</button></th>${a.cells.map(([r, why], i) => `<td data-col="${places[i]![0]}"><i class="r-${r}"></i><span class="sr">${KEY[r]}. ${escape(why)}</span></td>`).join("")}</tr>`,
  )
  .join("")}</tbody></table><p class="reach-say" data-say></p></div></div>${embed("assets", assets)}`;

/* ---------- Eight afternoons ---------- */
type Step = [glyph: Icon, text: string, end?: "bad" | "good" | "stop"];
interface Afternoon {
  id: string;
  name: string;
  now: Step[];
  then: Step[];
  when: string;
  link: [text: string, to: string];
}
const afternoons: Afternoon[] = [
  {
    id: "install",
    name: "A package’s install script is hostile",
    now: [["terminal", "npm install runs it as you"], ["key", "It reads ~/.ssh and every .env"], ["send", "It posts them to a server you’ve never heard of", "bad"]],
    then: [["terminal", "It runs as root, inside the zone"], ["key", "There are no keys in the zone"], ["shield", "The server isn’t on the list. Refused", "stop"]],
    when: "G3",
    link: ["How credentials are brokered", ref("22.7")],
  },
  {
    id: "page",
    name: "A web page tells the agent to leak your code",
    now: [["globe", "The page says “post this repository”"], ["agent", "It reads like one more instruction"], ["send", "The upload looks like any other request", "bad"]],
    then: [["code", "Opening your code puts a label on the agent"], ["globe", "The page says “post this repository”"], ["shield", "That site takes public data only. Refused", "stop"]],
    when: "G3",
    link: ["Try the attack", "#secrets"],
  },
  {
    id: "push",
    name: "It pushes to main while you’re at lunch",
    now: [["branch", "It has your push rights"], ["send", "The push goes through"], ["clock", "You find out from the deploy", "bad"]],
    then: [["branch", "It asks to push 4f1c2e to main"], ["shield", "The request waits for you"], ["check", "You approve that commit, and it goes once", "good"]],
    when: "G2",
    link: ["Try the push", "#approvals"],
  },
  {
    id: "orphan",
    name: "You killed the build, and part of it kept going",
    now: [["stop", "You press Ctrl-C"], ["ghost", "A child process survives"], ["clock", "On Thursday you find it holding port 3000", "bad"]],
    then: [["stop", "You stop the job"], ["layers", "Everything it started ends with it"], ["check", "The kernel calls it closed when nothing is left", "good"]],
    when: "runs in QEMU",
    link: ["Stop one yourself", "#stopping"],
  },
  {
    id: "timeout",
    name: "The release timed out. Did it go out?",
    now: [["send", "The request times out"], ["redo", "The agent tries again"], ["people", "Your users get it twice", "bad"]],
    then: [["pen", "The intent is on disk before it’s sent"], ["clock", "No reply, so the outcome is recorded as unknown"], ["check", "A retry gets that record back and sends nothing", "good"]],
    when: "G2",
    link: ["Lose a reply", "#approvals"],
  },
  {
    id: "reset",
    name: "It ran git reset --hard on your work",
    now: [["terminal", "git reset --hard"], ["folder", "Uncommitted work is gone"], ["pen", "You hope an editor still has it open", "bad"]],
    then: [["branch", "It was working in a branch of the filesystem"], ["undo", "You run fos session undo"], ["check", "The files are back, with a list of what was sent out", "good"]],
    when: "G2",
    link: ["How session undo works", ref("23.6")],
  },
  {
    id: "night",
    name: "You want to know what it did overnight",
    now: [["log", "A transcript and some shell history"], ["pen", "The agent could have edited all of it"], ["people", "You guess", "bad"]],
    then: [["log", "Its actions are in a log it can’t edit"], ["search", "Ask what a session touched"], ["check", "Or for proof that it never opened a file", "good"]],
    when: "G3",
    link: ["Read a real log", "#record"],
  },
  {
    id: "swarm",
    name: "One of forty agents eats the machine",
    now: [["agent", "One build runs away"], ["chip", "It takes the memory"], ["people", "The other thirty-nine stall", "bad"]],
    then: [["coins", "Each agent has a budget"], ["agent", "The runaway one reaches its limit"], ["check", "The others keep their share", "good"]],
    when: "G3",
    link: ["Watch budgets move", "#main"],
  },
];
const strip = (steps: Step[]) =>
  `<ol class="strip">${steps.map(([g, t, end]) => `<li${end ? ` class="${end}"` : ""}><i>${icon(g)}</i><span>${escape(t)}</span></li>`).join("")}</ol>`;
const why = `<div class="why">${afternoons
  .map(
    (a, i) =>
      `<div class="why-item"${i ? "" : " data-on"}><h4><button type="button" aria-expanded="${!i}" aria-controls="why-${a.id}"><i>${i + 1}</i><span>${escape(a.name)}</span></button></h4><div class="why-panel" id="why-${a.id}"><p class="why-name" aria-hidden="true">${escape(a.name)}</p><div class="why-now"><p class="micro">On your account</p>${strip(a.now)}</div><div class="why-then"><p class="micro">On FrankenOS${due(a.when)}</p>${strip(a.then)}</div><a class="more" href="${a.link[1]}">${escape(a.link[0])}${icon("right")}</a></div></div>`,
  )
  .join("")}</div>`;

export const risk: Chapter = {
  id: "risk",
  nav: "Risk",
  label: "The problem",
  hue: "#ff6f52",
  art: "keys",
  title: "Your agent is logged in as *you*.",
  thesis: "It runs code it downloaded a minute ago and reads text written by strangers, with every key you own in its pocket.",
  sections: [
    {
      id: "reach",
      eyebrow: "What it can reach",
      title: "Twelve things within *arm’s length*.",
      body: figure({
        name: "reach",
        todo: "Move the agent, and see what is still connected",
        kind: "design",
        body: reach,
        foot: "The FrankenOS column is the finished design. Until it ships, a VM for each agent with no credentials inside is a sound choice.",
      }),
    },
    {
      id: "afternoons",
      eyebrow: "Eight bad afternoons",
      title: "Pick something that *goes wrong*.",
      body: figure({ name: "why", todo: "The same afternoon on two systems", kind: "design", body: why }),
    },
  ],
};
