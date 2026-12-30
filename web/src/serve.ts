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
export const serve = (port = 0, rootDir = out) =>
  Bun.serve({
    hostname: "127.0.0.1",
    port,
    fetch(request) {
      const url = new URL(request.url);
      const headers = { ...isolation };
      const direct = resolveFileIn(rootDir, url.pathname, false);
      if (direct) return new Response(Bun.file(direct), { headers });
      const indexed = findIn(rootDir, url.pathname);
      if (indexed) {
        if (!url.pathname.endsWith("/")) {
          url.pathname += "/";
          return Response.redirect(url.href, 308);
        }
        return new Response(Bun.file(indexed), { headers });
      }
      const missing = resolveFileIn(rootDir, "/404.html", false);
      return missing ? new Response(Bun.file(missing), { status: 404, headers }) : new Response("Not Found", { status: 404, headers });
    },
  });
if (import.meta.main) console.log(`http://127.0.0.1:${serve(Number(process.env.PORT ?? 8788)).port}/`);
