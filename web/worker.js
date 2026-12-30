// Runs before the static assets: one canonical address, the headers in headers.js, two types the asset
// server leaves incomplete, and no caching of what isn't there.
import { isolation } from "./headers.js";

const TYPES = {
  // Browsers compile WebAssembly while it downloads only when it has this type.
  wasm: "application/wasm",
  // Without a charset, the plan's punctuation is garbled when it is opened in a tab.
  md: "text/markdown; charset=utf-8",
};

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.protocol === "http:" || url.hostname === "www.franken-os.com") {
      url.protocol = "https:";
      url.hostname = "franken-os.com";
      return Response.redirect(url.href, 308);
    }
    const found = await env.ASSETS.fetch(request);
    const response = new Response(found.body, found);
    for (const [name, value] of Object.entries(isolation)) response.headers.set(name, value);
    // Everything under /assets/ may be kept for a year, and without this that would go for its absence
    // too: a visitor who came while a new version was going out would keep the hole.
    if (!found.ok && found.status !== 304) response.headers.set("Cache-Control", "no-store");
    const ext = url.pathname.split(".").pop();
    const type = ext && Object.hasOwn(TYPES, ext) ? TYPES[ext] : undefined;
    if (type && found.ok) response.headers.set("Content-Type", type);
    return response;
  },
};
