// Runs before the static assets: one canonical address, the headers in headers.js, and two types the
// asset server leaves incomplete.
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
    const type = TYPES[url.pathname.split(".").pop()];
    if (type && found.ok) response.headers.set("Content-Type", type);
    return response;
  },
};
