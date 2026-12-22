# franken-os.com

The project's website: a home page whose figures run FrankenOS code in the browser, and the plan as searchable pages.

```bash
bun install
bun run build     # writes out/, then checks every link, heading, share card and search entry
bun run serve     # http://localhost:8788
bun run test      # types, and the engine against the results the figures rely on
bun run smoke     # uses every figure in Chrome, desktop and phone; add a URL to test the live site
bun run deploy    # build, test, then wrangler deploy
```

Three outputs are kept in the repository because building them needs more than Bun:

| Output | What it is | Redraw it |
|---|---|---|
| `engine/fos-web.wasm` | The region, Warden, label, Witness and Nerve crates in one module | `bun run engine`, then `bun run test`, after changing any of them |
| `media/art/` | The chapters' objects, and the still that stands in for the opening until its scene loads | `bun run art [name…]` after changing `src/scene/` |
| `media/share/` | A link preview for the home page, the plan and each of its sections | `bun run share [section…]` after changing `src/cards.ts` or `src/scene/` |

The last two need Chrome. Build again after either, because pages link to pictures by the hash of their contents. A new section in the plan needs a row in `src/cards.ts`; the build stops until it has one.

| To change | Edit |
|---|---|
| A chapter of the home page | `src/chapters/<name>.ts`: its words, and the markup of its figures |
| How a figure behaves | `src/figures/<name>.ts`, loaded when the figure is nearly on screen |
| The opening | `src/home.ts`, `src/figures/machine.ts`, and `src/scene/world.ts` for the 3D scene |
| A section's one-line summary | `src/cards.ts`, used by its page, the library and its link preview |
| Plan pages | `src/plan.ts` reads the plan, `src/reader.ts` lays it out |
| Styles | `static/site.css` for all pages, `static/home.css` for the home page |

Numbers on the page (packages in the boot image, crates and their sizes, unsafe sites, answered system calls, closed tasks) come from the repository at build time through `src/facts.ts`. The build fails if a source it reads has moved, or if a third-party package reaches the boot image.

Every figure has a tag for where its contents come from. `Live` is repository code running in the visitor's browser, `Recorded` is a saved run, `From source` is a file in this repository, and `Design` is the plan. Work that hasn't been built names the gate it is due at. Keep these true when editing: the page must not claim a speed, or anything as working that only the plan describes.

The recorded session in `src/session.ts` is copied from a boot of the console in QEMU. To replace it, take the whole session from one run and update its run id and date.
