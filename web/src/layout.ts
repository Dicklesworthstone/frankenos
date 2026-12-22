import { icon } from "./icons";

export const origin = "https://franken-os.com";
export const repo = "https://github.com/Dicklesworthstone/frankenos";
export const NAME = "FrankenOS";
export const escape = (s: string) =>
  s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");

/** One region inside another, the outer one sewn shut. */
export const mark = `<svg class="mark" viewBox="0 0 34 34" aria-hidden="true"><path class="outer" d="M12.5 3.5H9A5.5 5.5 0 0 0 3.5 9v16A5.5 5.5 0 0 0 9 30.5h16a5.5 5.5 0 0 0 5.5-5.5V9A5.5 5.5 0 0 0 25 3.5h-3.5"/><path class="stitch" d="m13.2 6.4 1.6-5.8M16.2 6.4l1.6-5.8M19.2 6.4l1.6-5.8"/><rect class="inner" x="11" y="11" width="12" height="12" rx="3.2"/></svg>`;

export interface Shell {
  title: string;
  path: string;
  body: string;
  description?: string;
  /** The middle of the header: the chapters of the home page, or the site's sections. */
  nav?: string;
  dock?: string;
  head?: string;
  solid?: boolean;
  /** The page's share card, with its content hash, and what it shows. */
  share: { src: string; wide?: string; alt: string };
  version: (file: string) => string;
}

const site = (path: string) =>
  [
    ["/", "Overview"],
    ["/#boot", "Boot it"],
    ["/#attack", "Attack it"],
    ["/#status", "Roadmap"],
    ["/plan/", "The plan"],
  ]
    .map(
      ([to, label]) =>
        `<a href="${to}"${path === to || (to === "/plan/" && path.startsWith("/plan/")) ? ' aria-current="page"' : ""}>${label}</a>`,
    )
    .join("");

export const DESCRIPTION =
  "A new operating system in Rust, for machines where AI agents do the work. Boot its kernel in your browser, run SQLite on it, then attack it and watch the keys stay in.";

export function shell(o: Shell) {
  const description = o.description ?? DESCRIPTION;
  const full = o.path === "/" ? o.title : `${o.title} · ${NAME}`;
  const url = origin + o.path;
  const meta: [string, string, string][] = [
    ["name", "description", description],
    ["property", "og:type", "website"],
    ["property", "og:site_name", NAME],
    ["property", "og:title", full],
    ["property", "og:description", description],
    ["property", "og:url", url],
    ["property", "og:image", origin + o.share.src],
    ["property", "og:image:type", "image/jpeg"],
    ["property", "og:image:width", "1200"],
    ["property", "og:image:height", "630"],
    ["property", "og:image:alt", o.share.alt],
    ["name", "twitter:card", "summary_large_image"],
    ["name", "twitter:title", full],
    ["name", "twitter:description", description],
    ["name", "twitter:image", origin + (o.share.wide ?? o.share.src)],
    ["name", "twitter:image:alt", o.share.alt],
  ];
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover"><meta name="theme-color" content="#0b090a"><title>${escape(full)}</title>${meta
    .map(([kind, key, value]) => `<meta ${kind}="${key}" content="${escape(value)}">`)
    .join("")}<link rel="canonical" href="${url}"><link rel="icon" href="/icon.svg" type="image/svg+xml"><link rel="preload" href="/fonts/inter-latin.woff2" as="font" type="font/woff2" crossorigin><link rel="stylesheet" href="${o.version("/site.css")}">${o.head ?? ""}<script type="module" src="${o.version("/site.js")}"></script></head>
<body class="${[o.solid && "solid", o.dock && "docked"].filter(Boolean).join(" ")}"><a class="skip" href="#main">Skip to content</a><header class="top"><div class="bar"><a href="/" class="brand">${mark}${NAME}</a><nav class="chapters" aria-label="${o.nav ? "Chapters" : "Site"}">${o.nav ?? site(o.path)}</nav><div class="tools"><a class="find" href="/search/" data-palette aria-label="Search the plan">${icon("search")}<span>Search</span><kbd>/</kbd></a><a class="btn go sm" href="${repo}">GitHub${icon("out")}</a><details class="menu"><summary aria-label="Menu">${icon("menu")}</summary><nav aria-label="Menu">${o.nav ? `${o.nav}<a href="/plan/">The plan</a>` : site(o.path)}<a class="btn go" href="${repo}">GitHub${icon("out")}</a></nav></details></div></div><span class="progress" aria-hidden="true"><i></i></span></header>
<main id="main">${o.body}</main><footer class="end"><div class="wrap"><a href="/" class="brand">${mark}${NAME}</a><a href="/#boot">Boot it</a><a href="/#status">Roadmap</a><a href="/plan/">The plan</a><a href="/plan.md" download>Plan as Markdown</a><a href="${repo}">Source</a><a href="/licenses.txt">Licenses</a></div></footer>${o.dock ? `<nav class="dock" aria-label="Quick navigation"><ul>${o.dock}</ul></nav>` : ""}</body></html>`;
}
