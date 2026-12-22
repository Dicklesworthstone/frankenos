/** A hash chain that can be edited: the one a machine on this page wrote last, or a recorded one. */
import { call } from "../client/engine";
import { follow, type Entry } from "../client/machine";
import { describe, refused } from "../client/outcome";
import { $, $$, embedded, esc, latest } from "./lib";

type Row = Pick<Entry, "seq" | "kind" | "decision" | "outcome" | "target" | "hash"> & { what?: string };
const NAMES: Record<string, string> = { sqlite: "your SQLite session", lua: "your Lua session", console: "your console session", lab: "your last attack" };
const SHOWN = 7;

export default function chain(root: HTMLElement) {
  const list = $(root, "[data-list]");
  const say = $(root, "[data-say]");
  const from = $(root, "[data-from]");
  const reset = $<HTMLButtonElement>(root, '[data-do="reset"]');
  const newest = latest();
  let saved = embedded<Row[]>(root, "records");
  let waiting: [string, Row[]] | undefined;
  const inputs = () => $$<HTMLInputElement>(list, "input");
  const edited = () => inputs().some((input, i) => input.value !== saved[i]!.target);

  function draw() {
    list.innerHTML = saved
      .map((r) => {
        const what = r.what ?? (refused(r as Entry) ? "Refused" : describe(r as Entry).replace(r.target, "").trim().replace(/ (to|the folder)$/, ""));
        return `<li data-seq="${r.seq}"${refused(r as Entry) ? " data-refused" : ""}><span class="seq">${r.seq}</span><p class="what">${esc(what)}</p><input type="text" value="${esc(r.target)}" maxlength="16" autocomplete="off" autocapitalize="off" spellcheck="false" aria-label="Record ${r.seq}: ${esc(what)}"><dl><div><dt>hash now</dt><dd><code class="now">${r.hash}</code></dd></div><div><dt>on its disk</dt><dd><code class="disk">${r.hash}</code></dd></div></dl></li>`;
      })
      .join("");
  }
  const check = () => {
    const rows = $$(list, "[data-seq]");
    const records = saved.map((r, i) => ({ seq: r.seq, kind: r.kind, decision: r.decision, outcome: r.outcome, target: inputs()[i]!.value }));
    return newest(call<{ hashes: string[] }>("witness", { records }), ({ hashes }) => {
      const first = hashes.findIndex((h, i) => h !== saved[i]!.hash);
      rows.forEach((row, i) => {
        $(row, ".now").textContent = hashes[i]!;
        row.toggleAttribute("data-edited", records[i]!.target !== saved[i]!.target);
        row.toggleAttribute("data-bad", hashes[i] !== saved[i]!.hash);
      });
      reset.disabled = first < 0;
      say.dataset.kind = first < 0 ? "ok" : "bad";
      const after = saved.length - first - 1;
      say.textContent =
        first < 0
          ? `All ${saved.length === 1 ? "of it matches" : `${saved.length} hashes match`} what the kernel wrote to its disk.`
          : after
            ? `Record ${first + 1} was changed. Its hash and the ${after === 1 ? "one" : after} after it no longer match the disk.`
            : `Record ${first + 1} was changed. Its hash no longer matches the disk.`;
      if (first < 0 && waiting) take(...waiting);
    });
  };
  function take(name: string, rows: Row[]) {
    waiting = undefined;
    // The chain starts at the first record, so what is shown starts there too.
    saved = rows.slice(0, SHOWN);
    from.textContent = `From ${NAMES[name] ?? name}${rows.length > SHOWN ? `, the first ${SHOWN} of ${rows.length} records` : ""}`;
    draw();
    void check();
  }
  list.addEventListener("input", () => void check());
  reset.addEventListener("click", () => {
    inputs().forEach((input, i) => (input.value = saved[i]!.target));
    void check();
  });
  draw();
  void check();
  follow((name, rows) => {
    // An edit in progress isn't replaced under the visitor's hands.
    if (edited()) waiting = [name, rows];
    else take(name, rows);
  });
}
