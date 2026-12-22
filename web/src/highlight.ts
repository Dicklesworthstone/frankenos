/**
 * Colours code. The build paints the pages with it, and the editors use it on every key press. It never
 * changes the text: what a reader copies is what was written.
 */

/** Comment, string, number or constant, keyword, type, function or command, name of a field or flag, punctuation. */
type Kind = "c" | "s" | "n" | "k" | "t" | "f" | "a" | "p";
type Rule = [kind: Kind | "" | ((code: string, at: number) => Kind | ""), pattern: RegExp];
export type Token = [kind: Kind | "", text: string];

/** A whole word from a list. Followed by `not`, it is an ordinary name. */
const words = (list: string, not = "") => new RegExp(`\\b(?:${list.trim().replaceAll(/\s+/g, "|")})\\b${not}`);
/** To its closing mark, or to the end while someone is still typing it. */
const END = "(?![\\s\\S])";
const block = (open: string, close: string) => new RegExp(`${open}[\\s\\S]*?(?:${close}|${END})`);

const PUNCT: Rule = ["p", /[-+*\/%^#&~|<>=(){}\[\];:,.!?@\\]/];
const NAME: Rule = ["", /[A-Za-z_$][\w$]*/];
const QUOTED: Rule = ["s", /"(?:\\[\s\S]|[^"\\\n])*"?/];
const NUMBER: Rule = ["n", /0[xXbo][\da-fA-F_]+|\d[\d_]*(?:\.\d[\d_]*)?(?:[eE][+-]?\d+)?(?:[iu](?:8|16|32|64|128|size)|f32|f64)?/];
const CALL: Rule = ["f", /[A-Za-z_]\w*(?=\()/];
/** `LeaseId`, `T`, `u64`. */
const TYPE: Rule = ["t", /(?:[iu](?:8|16|32|64|128|size)|f32|f64|bool|char|str|usize)\b|[A-Z]\w*[a-z]\w*|[A-Z]\b/];
/** `LEASE_HELD`. */
const CONSTANT: Rule = ["n", /[A-Z][A-Z\d_]+\b/];

const RUST = words(`as async await break const continue crate dyn else enum extern fn for if impl in let loop match mod
  move mut pub ref return self Self static struct super trait type union unsafe use where while`);

/** A word where a shell expects a command. */
const command = (code: string, at: number) =>
  /(?:^|\n|&&|[|;(]|\s--)\s*$/.test(code.slice(Math.max(0, at - 80), at)) ? "f" : "";

const RULES = {
  rust: [
    ["c", /\/\/[^\n]*/],
    ["c", block("\\/\\*", "\\*\\/")],
    ["s", /b?r"[^"]*"|b?r#"[\s\S]*?"#|b?r##"[\s\S]*?"##/],
    ["s", /b?"(?:\\[\s\S]|[^"\\])*"?|b?'(?:\\[^'\n]+|[^\\'\n])'/],
    ["a", /#!?\[[^\]\n]*\]?|'[a-z_]\w*/],
    ["n", words("true false None")],
    ["k", RUST],
    ["f", /[a-z_]\w*!(?=\s*[({\[])/],
    TYPE,
    CONSTANT,
    NUMBER,
    ["f", /[a-z_]\w*(?=(?:(?:::)?<[^>()\n]*>)?\()/],
    NAME,
    PUNCT,
  ],
  /** FrankenOS's interface language. The words are those of nervec's parser. */
  nerve: [
    ["c", /\/\/[^\n]*/],
    QUOTED,
    ["n", /R[0-4]\b|@\d+/],
    ["t", /page(?=<)/],
    ["k", words("interface service method record error enum effect requires idempotency key dry_run errors tier unknown_fallback", "(?!\\s*:)")],
    TYPE,
    CONSTANT,
    ["n", /\d\w*/],
    CALL,
    NAME,
    PUNCT,
  ],
  lua: [
    ["c", block("--\\[\\[", "\\]\\]")],
    ["c", /--[^\n]*/],
    ["s", block("\\[\\[", "\\]\\]")],
    ["s", /"(?:\\[\s\S]|[^"\\\n])*"?|'(?:\\[\s\S]|[^'\\\n])*'?/],
    ["k", words("and break do else elseif end for function goto if in local not or repeat return then until while")],
    ["n", words("true false nil")],
    ["n", /0[xX][\da-fA-F]+|(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?/],
    // A call may leave out its brackets before a string or a table: `ipairs { … }`.
    ["f", /[A-Za-z_]\w*(?=\s*(?:[({"']|\[\[))/],
    NAME,
    PUNCT,
  ],
  sql: [
    ["c", /--[^\n]*/],
    ["c", block("\\/\\*", "\\*\\/")],
    ["s", /'(?:''|[^'])*'?/],
    ["a", /"(?:""|[^"])*"?|`[^`]*`?|[?:@$][A-Za-z_]\w*/],
    ["n", words("null true false")],
    ["t", words("int integer text real blob numeric")],
    ["k", words(`add all alter analyze and as asc attach autoincrement begin between by cascade case cast check collate
      column commit conflict constraint create cross database default deferrable delete desc detach distinct do drop each
      else end escape except exclusive exists explain filter foreign from full generated glob group having if ignore
      immediate in index inner insert instead intersect into is isnull join key left like limit match materialized
      natural not nothing notnull nulls of offset on or order outer over partition plan pragma primary query raise
      recursive references regexp reindex release rename replace returning right rollback row rows savepoint select set
      strict table temp temporary then to transaction trigger union unique update using vacuum values view virtual when
      where window with without`)],
    ["f", words(`abs avg changes char coalesce count date datetime dense_rank first_value format group_concat hex ifnull
      iif instr json json_extract julianday lag last_insert_rowid last_value lead length lower ltrim max min ntile nullif
      printf quote random rank round row_number rtrim sqlite_version strftime substr sum time total trim typeof unicode
      unixepoch upper zeroblob`, "(?=\\s*\\()")],
    ["n", /\d+(?:\.\d*)?(?:[eE][+-]?\d+)?|\.\d+/],
    NAME,
    PUNCT,
  ],
  json: [
    ["c", /\/\/[^\n]*/],
    ["a", /"(?:\\[\s\S]|[^"\\\n])*"(?=\s*:)/],
    QUOTED,
    ["n", /-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/],
    ["n", words("true false null")],
    NAME,
    PUNCT,
  ],
  /** The compact replies of `fos`: names, a count in brackets, then rows. */
  toon: [
    ["s", /"(?:\\[\s\S]|[^"\\\n])*"?/],
    ["a", /[A-Za-z_][\w.-]*(?=(?:\[\d+\])?(?:\{[^}\n]*\})?:(?:\s|$))/],
    ["a", /\{[^}\n]*\}(?=:)/],
    ["n", words("true false null")],
    ["", /[A-Za-z_][\w/.@-]*/],
    ["n", /-?\d[\w.]*/],
    PUNCT,
  ],
  sh: [
    ["c", /#[^\n]*/],
    ["s", /"(?:\\[\s\S]|[^"\\])*"?|'[^']*'?/],
    ["n", /\$\{[^}\n]*\}?|\$\w+/],
    ["a", /--?[A-Za-z][\w-]*|[A-Za-z_]\w*(?==)/],
    ["t", /<[^<>\s][^<>\n]*>/],
    ["n", /\d+(?![\w.\/:-])/],
    [command, /[\w.\/~@:%+*^!][\w.\/~@:%+*^!,#-]*/],
    ["p", /[-&|;<>(){}\[\]=\\$?]/],
  ],
  /** How a command is called, and what it does. */
  usage: [
    ["f", /^[a-z][\w-]*(?: [a-z][\w-]*)*/],
    ["t", /<[^<>\n]+(?:<[^<>\n]*>)?>/],
    ["a", /--?[A-Za-z][\w-]*/],
    ["k", /[A-Za-z]+(?=:)/],
    ["n", /R[0-4]\b|[A-Z][A-Z\d_]{2,}\b|[A-Z][a-z\d]+(?:[A-Z][a-z\d]*)+/],
    NAME,
    PUNCT,
  ],
  /** Boxes and arrows step back behind the words in them. */
  diagram: [
    ["p", /[\u2190-\u21ff\u2500-\u25ff·]+/],
    ["c", /\([^()\n]*\)/],
    ["k", /[A-Z]{4,}\b/],
    ["f", /(?:fos-\w+|(?:atp|block|dns|ffs|memory|net|vessel)d)\b/],
    ["t", words("Atlas Depot Frame Graft Nerve Nucleus Vessel Warden Witness")],
    ["", /[\w-]+/],
    ["p", /[,;:]/],
  ],
  /** Folders and files. */
  tree: [
    ["f", /[\w.-]+\/(?=\s|$)/],
    ["", /[\w.-]+/],
    PUNCT,
  ],
  /** A few words of code in a sentence. */
  code: [
    ["s", /"(?:\\[\s\S]|[^"\\])*"?/],
    // Paths, identifiers of the plan and hyphenated names stay in one piece.
    ["", /[A-Z]{2,8}(?:-[A-Z]+)*[-.]\d[\w.…]*|[\w.@~*]*\/[\w.@~*\/{},<>-]*|[a-z_][\w.]*(?:-[\w.*]+)+/],
    ["a", /--?[a-z][\w-]*|#!?\[[^\]]*\]/],
    ["k", RUST],
    ["n", words("true false null nil None")],
    TYPE,
    CONSTANT,
    ["n", /(?:0x)?\d[\w.]*/],
    CALL,
    NAME,
    PUNCT,
  ],
} satisfies Record<string, Rule[]>;
export type Language = keyof typeof RULES;

const ALIAS: Record<string, Language> = { rs: "rust", bash: "sh", shell: "sh", console: "sh", jsonc: "json" };
/** The rules for the language named on a block. */
export const named = (name: string): Language | undefined =>
  Object.hasOwn(RULES, name) ? (name as Language) : Object.hasOwn(ALIAS, name) ? ALIAS[name] : undefined;

const COMMANDS = /^\s*(?:apt|bash|br|bv|cargo|curl|docker|fos|ft|git|node|npm|pip|python3?|rch|rustup|sh|ssh|sudo|ubs) \S/;
const QUERY = /^\s*(?:ALTER|BEGIN|CREATE|DELETE|EXPLAIN|INSERT|PRAGMA|SELECT|UPDATE|WITH) \S/;
/** The language of a block that doesn't name one. */
export function guess(code: string): Language {
  const first = code.trimStart().split("\n", 1)[0]!;
  if (/[\u2500-\u257f]/.test(code)) return "diagram";
  if (/^interface [\w.]+@\d/.test(first)) return "nerve";
  if (/^[\w.-]+\/$/.test(first)) return "tree";
  if (/^fos .*<\w/.test(first)) return "usage";
  if (COMMANDS.test(first)) return "sh";
  if (QUERY.test(first)) return "sql";
  if (/^[\w-]+: \S/.test(first)) return "toon";
  if (/^[{[]\s*(?:"|$)/.test(first)) return "json";
  return "code";
}

const ready = new Map<Language, RegExp>();
export function tokens(code: string, language: Language): Token[] {
  // SQLite's own commands, such as `.import --csv file table`, are written like a shell's.
  const lang = language === "sql" && /^\s*\./.test(code) ? "sh" : language;
  const rules: Rule[] = RULES[lang];
  let pattern = ready.get(lang);
  if (!pattern) ready.set(lang, (pattern = new RegExp(rules.map(([, r]) => `(${r.source})`).join("|"), lang === "sql" ? "gim" : "gm")));
  const out: Token[] = [];
  const put = (kind: Kind | "", text: string) => {
    const last = out.at(-1);
    if (last?.[0] === kind) last[1] += text;
    else if (text) out.push([kind, text]);
  };
  let at = 0;
  for (const m of code.matchAll(pattern)) {
    put("", code.slice(at, m.index));
    const kind = rules[m.findIndex((g, i) => i > 0 && g !== undefined) - 1]![0];
    put(typeof kind === "function" ? kind(code, m.index) : kind, m[0]);
    at = m.index + m[0].length;
  }
  put("", code.slice(at));
  return out;
}

const escape = (s: string) => s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");
/** The code as HTML, in colour. */
export const paint = (code: string, language: Language) =>
  tokens(code, language)
    .map(([kind, text]) => (kind ? `<span class="tk-${kind}">${escape(text)}</span>` : escape(text)))
    .join("");
/** A few words of code in a sentence. */
export const inline = (code: string) => paint(code, COMMANDS.test(code) ? "sh" : QUERY.test(code) ? "sql" : "code");
