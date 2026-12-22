/** The interface compiler, run on whatever is in the box. */
import { painted } from "../client/editor";
import { call } from "../client/engine";
import { paint as colour, type Language } from "../highlight";
import { $, esc, fmt, latest, seg } from "./lib";

interface Reply {
  files?: Record<string, string>;
  diagnostics?: string[];
}
interface Command {
  command: string;
  effect: string;
  flags: { flag: string; nerve_type: string; optional: boolean }[];
  schema: { errors: string[] };
}

export default async function tools(root: HTMLElement) {
  const input = $<HTMLTextAreaElement>(root, "textarea");
  const code = $(root, ".nerve-out code");
  const size = $(root, "[data-size]");
  const original = input.value;
  const newest = latest();
  const repaint = painted(input, () => "nerve");
  let reply: Reply = {};
  let timer = 0;

  /** Usage lines, laid out from the generated command surface. */
  const usage = (json: string) =>
    (JSON.parse(json) as { commands: Command[] }).commands
      .map((c) => {
        const flags = c.flags
          .filter((f) => !["--fields", "--cursor", "--limit"].includes(f.flag))
          .map((f) => {
            const text = f.nerve_type === "bool" ? f.flag : `${f.flag} <${f.nerve_type.replace(/^Option<(.+)>$/, "$1")}>`;
            return `    ${f.optional ? `[${text}]` : text}`;
          });
        const errors = c.schema.errors.length ? `\n  errors: ${c.schema.errors.join(", ")}` : "";
        return [c.command, ...flags].join("\n") + `\n  effect: ${c.effect}${errors}`;
      })
      .join("\n\n");
  function paint() {
    const bad = reply.diagnostics;
    root.toggleAttribute("data-bad", Boolean(bad));
    if (bad) {
      size.textContent = `${bad.length} ${bad.length === 1 ? "problem" : "problems"}`;
      code.innerHTML = bad.map((d) => esc(d)).join("\n\n");
      return;
    }
    if (!reply.files) return;
    const files = reply.files;
    const [text, language]: [string, Language] =
      out.value === "mcp"
        ? [JSON.stringify((JSON.parse(files["mcp_tools.json"]!) as { tools: unknown }).tools, null, 2), "json"]
        : out.value === "cli"
          ? [usage(files["cli_surface.json"]!), "usage"]
          : [files["ipc_binding.rs"]!, "rust"];
    size.textContent = `${fmt(text.split("\n").length)} lines`;
    code.innerHTML = colour(text, language);
  }
  const out = seg(root, "out", () => {
    paint();
    $(root, ".nerve-out pre").scrollTo({ top: 0, left: 0 });
  });
  const compile = () =>
    newest(call<Reply>("nerve", { source: input.value }), (r) => {
      reply = r;
      paint();
    });
  input.addEventListener("input", () => {
    clearTimeout(timer);
    timer = window.setTimeout(compile, 200);
  });
  $(root, '[data-do="break"]').addEventListener("click", () => {
    // Every method has to say how hard its effect is to undo.
    input.value = original.replace(/\n +effect R1;/, "");
    repaint();
    void compile();
  });
  $(root, '[data-do="reset"]').addEventListener("click", () => {
    input.value = original;
    repaint();
    void compile();
  });
  await compile();
}
