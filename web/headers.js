/**
 * Sent with every response. Typing into the running machine needs shared memory, which browsers give
 * only to pages that keep themselves apart from other sites. The machine's script needs the second
 * one too.
 */
export const isolation = {
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Embedder-Policy": "require-corp",
};
