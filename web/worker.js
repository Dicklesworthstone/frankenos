// Runs before the static assets: one canonical address, and two types the asset server leaves incomplete.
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
    const response = await env.ASSETS.fetch(request);
    const type = TYPES[url.pathname.split(".").pop()];
    if (!type || !response.ok) return response;
    const typed = new Response(response.body, response);
    typed.headers.set("Content-Type", type);
    return typed;
  },
};
