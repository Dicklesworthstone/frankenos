# franken-os.com

The project's website: a home page that boots the FrankenOS kernel in the browser, and the plan as searchable pages.

```bash
bun install
bun run build     # writes out/, then checks every link, heading, share card and search entry
bun run serve     # http://localhost:8788
bun run test      # types, and the engine against the results the figures rely on
bun run smoke     # uses every figure in Chrome, desktop and phone; add a URL to test the live site
bun run deploy    # build, test, then wrangler deploy
```

These outputs are kept in the repository because building them needs more than Bun:

| Output | What it is | Redraw it |
|---|---|---|
| `engine/fos-guest.wasm` | The boot image's kernel (`fos_boot::nucleus`) with the computer of `engine/src/bin/guest/` under it: an Arm64 interpreter for user programs, memory with page tables, a disk and a network card | `bun run engine <commit>`, then `bun run test`, after changing the kernel or the computer. A build worker makes it from exactly that commit. Without one it takes the files as they are, unfinished changes of others included |
| `engine/fos-web.wasm` | The region, Warden, label, Witness and Nerve crates in one module | The same |
| `engine/disks/` | A GPT and ext4 disk for each program, with the program's SHA-256 and place on it | `engine/programs.sh`, which builds SQLite, Lua, the console and the attacks' Lua as static Arm64 programs with zig and rustup |
| `media/art/` | The chapters' objects, and the still that stands in for the opening until its scene loads | `bun run art [name…]` after changing `src/scene/` |
| `media/share/` | A link preview for the home page, the plan and each of its sections | `bun run share [section…]` after changing `src/cards.ts` or `src/scene/` |

The landing gate (`scripts/check.sh`) builds both engines from the commit under test and runs `src/engine.test.ts` and `src/guest.test.ts` with that build. It says when the files here were made of other sources (`engine/built.json` keeps a digest of them), and it fails when a program names a folder of the machine that built it. `src/highlight.test.ts` runs only in `bun run test`.

The pictures need Chrome. Build again after either, because pages link to pictures by the hash of their contents. A new section in the plan needs a row in `src/cards.ts`; the build stops until it has one.

| To change | Edit |
|---|---|
| A chapter of the home page | `src/chapters/<name>.ts`: its words, and the markup of its figures |
| How a figure behaves | `src/figures/<name>.ts`, loaded when the figure is nearly on screen |
| The attacks, and the ways out for a stolen key | `src/attacks.ts`; `src/guest.test.ts` runs them all |
| What the program buttons type | `src/programs.ts`, also run by the tests |
| The scene beside the terminal | `src/scene/room.ts`, driven by the kernel's trace in `src/figures/rig.ts` |
| The opening | `src/home.ts`, `src/figures/machine.ts`, and `src/scene/world.ts` for the 3D scene |
| A section's one-line summary | `src/cards.ts`, used by its page, the library and its link preview |
| Plan pages | `src/plan.ts` reads the plan, `src/reader.ts` lays it out |
| The colours of code | `src/highlight.ts`, for the build and the editors alike; `src/client/editor.ts` paints a field as someone types. The build stops at a block without colour |
| Styles | `static/site.css` for all pages, `static/home.css` for the home page |

Numbers on the page (packages in the boot image, crates and their sizes, unsafe sites, answered system calls, closed tasks) come from the repository at build time through `src/facts.ts`. The build fails if a source it reads has moved, or if a third-party package reaches the boot image.

Typing at a program blocks a worker on a `SharedArrayBuffer`, which browsers allow only on an isolated page. `headers.js` holds the two headers for it; the Worker and the local server both send them. A picture, script or font from another origin will not load.

Every figure has a tag for where its contents come from. `Live` is repository code running in the visitor's browser, `Recorded` is a saved run, `From source` is a file in this repository, and `Design` is the plan. Work that is still to come names its milestone. Keep these true when editing: claim no speed, and describe as running only what runs.

The recorded session in `src/session.ts` is copied from a boot of the console in QEMU. To replace it, take the whole session from one run and update its run id and date.
