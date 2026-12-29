/** Serves out/ the way the Worker does. PORT chooses the port; 0 takes any free one. */
import { realpathSync, statSync } from "node:fs";
import { join, resolve, sep } from "node:path";
import { isolation } from "../headers.js";

const out = resolve(import.meta.dir, "../out");
const within = (root: string, candidate: string) =>
  candidate === root || candidate.startsWith(root.endsWith(sep) ? root : root + sep);
const realFileWithin = (realRoot: string, candidate: string): string | undefined => {
  try {
    if (!statSync(candidate).isFile()) return undefined;
    const real = realpathSync(candidate);
    return within(realRoot, real) ? real : undefined;
  } catch {
    return undefined;
  }
};
/** Resolves a URL pathname strictly inside `root`, rejecting traversal, symlinks escaping `root`, NULs and bad percent-encoding. */
export const resolveFileIn = (root: string, path: string, allowIndex = true): string | undefined => {
  let decoded: string;
  try {
    decoded = decodeURIComponent(path);
  } catch {
    return undefined;
  }
  if (decoded.includes("\0")) return undefined;
  let realRoot: string;
  try {
    realRoot = realpathSync(resolve(root));
  } catch {
    return undefined;
  }
  const target = resolve(realRoot, decoded.replace(/^\/+/, ""));
  if (!within(realRoot, target)) return undefined;
  return realFileWithin(realRoot, target) ?? (allowIndex ? realFileWithin(realRoot, join(target, "index.html")) : undefined);
};
export const findIn = (root: string, path: string) => resolveFileIn(root, path, true);
const find = (path: string) => findIn(out, path);
export const serve = (port = 0) =>
  Bun.serve({
    port,
    fetch(request) {
      const found = find(new URL(request.url).pathname);
      // The card page is set from a string, so its fonts are cross-origin requests.
      const headers = { ...isolation, "access-control-allow-origin": "*" };
      if (found) return new Response(Bun.file(found), { headers });
      const missing = resolveFileIn(out, "/404.html", false);
      return missing ? new Response(Bun.file(missing), { status: 404, headers }) : new Response("Not Found", { status: 404, headers });
    },
  });
if (import.meta.main) console.log(`http://localhost:${serve(Number(process.env.PORT ?? 8788)).port}/`);
