/** Pushes, judged by the kernel's policy engine. The whole history is replayed for every new step. */
import { call } from "../client/engine";
import { $, $$, esc, seg } from "./lib";

type Act =
  | { do: "push"; ref: string; commit: number; key: number; lost: boolean }
  | { do: "approve"; ref: string; commit: number }
  | { do: "settle"; intent: number; ref: string; commit: number }
  | { do: "audit"; degraded: boolean };
interface Row {
  refused?: string;
  receipt?: string;
  existing?: number;
  intent?: number;
  arrived: number;
  left: number;
}
const COMMITS = ["", "4f1c2e", "9be07a"];
const USES = 3;
/** Steps the log shows. */
const LISTED = 40;

export default function approvals(root: HTMLElement) {
  const log = $(root, "[data-log]");
  const empty = log.innerHTML;
  let acts: Act[] = [];
  let rows: Row[] = [];
  let queue = Promise.resolve();
  const settling = new Set<number>();

  const branch = seg(root, "ref", () => {});
  const commit = seg(root, "commit", () => {});
  const network = seg(root, "lost", () => {});
  const what = (a: { ref: string; commit: number }) => `<code>${a.ref}</code> at <code>${COMMITS[a.commit]}</code>`;

  /** What happened, in one sentence, and why. */
  function tell(a: Act, r: Row): [kind: string, head: string, text: string] {
    if (a.do === "approve") return ["you", "You approved", `One push of ${what(a)}. Nothing else.`];
    if (a.do === "audit")
      return a.degraded
        ? ["you", "Log failing", "The log is losing records."]
        : ["you", "Log recovered", "Records are being kept again."];
    if (r.refused) {
      const why: Record<string, string> = {
        ScopeSubstitutionDenied: a.do === "push" ? `No grant or approval covers ${what(a)}.` : esc(r.refused),
        AuditDegraded: "While the log is losing records, nothing that needs one may go out.",
      };
      return ["bad", "Refused", why[r.refused] ?? esc(r.refused)];
    }
    if (a.do === "settle") return ["ok", "Looked up", `The remote has ${what(a)}, so the record now says confirmed.`];
    if (r.existing !== undefined)
      return r.receipt === "Unknown"
        ? ["hold", "Not sent again", `This push of ${what(a)} is already on record as unknown.`]
        : ["ok", "Not sent again", `${what(a)} is already confirmed.`];
    if (r.receipt === "Unknown") return ["hold", "Unknown", `${what(a)} was sent, and the reply was lost.`];
    return ["ok", "Pushed", `${what(a)} was logged, sent and confirmed.`];
  }
  /** How far the newest step got, stage by stage. */
  function pipe(): Record<string, [state: string, note: string]> {
    const a = acts.at(-1);
    const r = rows.at(-1);
    if (!a || !r) return {};
    if (a.do === "approve") return { decide: ["you", "you said yes to one push"] };
    if (a.do === "audit") return { write: a.degraded ? ["bad", "the log is failing"] : ["ok", "the log is back"] };
    if (a.do === "settle") {
      if (r.refused === "AuditDegraded") return { write: ["bad", "can’t be recorded"] };
      if (r.refused) return { receipt: ["bad", r.refused] };
      return { receipt: ["ok", "found, and confirmed"] };
    }
    const ask: [string, string] = ["ok", `${a.ref} at ${COMMITS[a.commit]}`];
    if (r.refused === "AuditDegraded") return { ask, write: ["bad", "can’t be recorded"] };
    if (r.refused) return { ask, decide: ["bad", "no grant, no approval"] };
    if (r.existing !== undefined) return { ask, decide: ["hold", "already on record"] };
    const sent = { ask, decide: ["ok", "one permit"], write: ["ok", "on disk"], send: ["ok", "once"] } as Record<string, [string, string]>;
    return { ...sent, receipt: r.receipt === "Unknown" ? ["hold", "no reply: unknown"] : ["ok", "confirmed"] };
  }
  const stages = $$(root, "[data-stage]");
  function paint() {
    const reached = pipe();
    stages.forEach((s, i) => {
      const [state, note] = reached[s.dataset.stage!] ?? ["", ""];
      s.dataset.state = state;
      $(s, "em").textContent = note;
      // Restarts the stage's entrance, one after another.
      s.style.animation = "none";
      void s.offsetWidth;
      s.style.animation = "";
      s.style.setProperty("--d", `${i * 90}ms`);
    });
    const last = rows.at(-1);
    $(root, '[data-of="arrived"]').textContent = String(last?.arrived ?? 0);
    $(root, '[data-of="left"]').textContent = String(last?.left ?? USES);
    if (!acts.length) {
      log.innerHTML = empty;
      return;
    }
    // Only the newest unanswered push offers a lookup.
    const open = rows.findLastIndex((r) => r.receipt === "Unknown");
    const intent = open < 0 ? undefined : (rows[open]!.intent ?? rows[open]!.existing);
    const settled = acts.some((a) => a.do === "settle" && a.intent === intent);
    log.innerHTML = acts
      .map((a, i) => {
        const [kind, head, text] = tell(a, rows[i]!);
        const look = i === open && !settled ? `<button type="button" class="btn sm" data-look="${intent}">Look it up</button>` : "";
        return `<li class="k-${kind}"><b>${head}</b><span>${text}</span>${look}</li>`;
      })
      .slice(-LISTED)
      .reverse()
      .join("");
  }
  const isAuditFailing = () => {
    const lastAudit = acts.findLast((a) => a.do === "audit");
    return Boolean(lastAudit && lastAudit.do === "audit" && lastAudit.degraded);
  };
  /** Adds steps one after another, so quick clicks keep their order. None is ever left out: the grant's count depends on all of them. */
  const step = (build: () => Act[], fresh: boolean) => {
    const work = queue.then(async () => {
      const next = build();
      if (!next.length) return;
      const all = fresh ? next : [...acts, ...next];
      const r = await call<{ steps: Row[] }>("warden", { uses: USES, steps: all });
      if (fresh) settling.clear();
      acts = all;
      rows = r.steps;
      paint();
    });
    // One that fails doesn't take the later ones with it.
    queue = work.catch((error) => {
      console.error(error);
    });
    return work;
  };
  const add = (...next: Act[]) => step(() => next, false);
  const addAfterHeal = (...next: Act[]) =>
    step(() => (isAuditFailing() ? [{ do: "audit", degraded: false }, ...next] : next), false);
  const begin = (...next: Act[]) => step(() => next, true);
  const push = (ref: string, c: number, lost = false): Act => ({ do: "push", ref, commit: c, key: c * 10 + (ref === "main" ? 1 : 2), lost });

  $(root, '[data-do="push"]').addEventListener("click", () => {
    void addAfterHeal(push(branch.value, Number(commit.value), network.value === "yes")).catch(() => {});
  });
  $(root, '[data-do="approve"]').addEventListener("click", () => {
    void addAfterHeal({ do: "approve", ref: branch.value, commit: Number(commit.value) }).catch(() => {});
  });
  log.addEventListener("click", (event) => {
    const button = (event.target as Element).closest<HTMLButtonElement>("[data-look]");
    if (!button || button.disabled) return;
    const intent = Number(button.dataset.look);
    if (settling.has(intent) || acts.some((x) => x.do === "settle" && x.intent === intent)) return;
    const at = rows.findIndex((r) => r.intent === intent);
    const a = acts[at];
    if (a?.do !== "push") return;
    button.disabled = true;
    settling.add(intent);
    void step(
      () => (acts.some((x) => x.do === "settle" && x.intent === intent) ? [] : [{ do: "settle", intent, ref: a.ref, commit: a.commit }]),
      false,
    )
      .catch(() => {})
      .finally(() => settling.delete(intent));
  });
  const set = (ref: string, c: string, lost: string) => {
    branch.set(ref);
    commit.set(c);
    network.set(lost);
  };
  for (const b of $$<HTMLButtonElement>(root, "[data-play]"))
    b.addEventListener("click", () => {
      let work: Promise<void>;
      switch (b.dataset.play) {
        case "main":
          set("main", "1", "no");
          work = begin(push("main", 1));
          break;
        case "swap":
          set("main", "2", "no");
          work = begin({ do: "approve", ref: "main", commit: 1 }, push("main", 2), push("main", 1));
          break;
        case "lost":
          set("staging", "1", "yes");
          work = begin(push("staging", 1, true), push("staging", 1, true));
          break;
        default:
          set("staging", "1", "no");
          work = begin({ do: "audit", degraded: true }, push("staging", 1));
          break;
      }
      void work.catch(() => {});
    });

  // Opens with one push that the grant covers and one that it doesn't.
  commit.set("2");
  branch.set("main");
  return add(push("staging", 1), push("main", 2));
}
