/** The recorded log's hash chain, recomputed as its records are edited. */
import { call } from "../client/engine";
import { $, $$, embedded, latest } from "./lib";

interface Saved {
  seq: number;
  kind: number;
  target: string;
  hash: string;
}

export default async function chain(root: HTMLElement) {
  const saved = embedded<Saved[]>(root, "records");
  const rows = $$(root, "[data-seq]");
  const inputs = rows.map((r) => $<HTMLInputElement>(r, "input"));
  const say = $(root, "[data-say]");
  const reset = $<HTMLButtonElement>(root, '[data-do="reset"]');
  const newest = latest();
  const check = () => {
    const records = saved.map((r, i) => ({ seq: r.seq, kind: r.kind, target: inputs[i]!.value }));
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
          ? "All seven hashes match the ones the kernel wrote to its disk."
          : after
            ? `Record ${first + 1} was changed. Its hash and the ${after === 1 ? "one" : after} after it no longer match the disk.`
            : `Record ${first + 1} was changed. Its hash no longer matches the disk.`;
    });
  };
  for (const input of inputs) input.addEventListener("input", check);
  reset.addEventListener("click", () => {
    inputs.forEach((input, i) => (input.value = saved[i]!.target));
    void check();
  });
  await check();
}
