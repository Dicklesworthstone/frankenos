/** The colours of code: what gets which, and that the text stays what it was. */
import { describe, expect, test } from "bun:test";
import { attacks, HELPERS, ways } from "./attacks";
import { lease } from "./facts";
import { guess, inline, named, paint, tokens, type Language } from "./highlight";
import { bytes } from "./plan";
import { queries, songs, tour } from "./programs";

const blocks = [...bytes.toString("utf8").matchAll(/^```(\w*)\n([\s\S]*?)^```$/gm)].map((m) => ({ tag: m[1]!, code: m[2]! }));
const samples: [Language, string][] = [
  ...attacks.map((a): [Language, string] => ["lua", a.script]),
  ...[HELPERS, ...Object.values(ways)].map((w): [Language, string] => ["lua", w]),
  ...songs.map((s): [Language, string] => ["lua", s.type]),
  ...queries.map((q): [Language, string] => ["sql", q.type]),
  ...tour.map((t): [Language, string] => ["sh", t.type]),
  ["nerve", lease],
  ...blocks.map((b): [Language, string] => [guess(b.code), b.code]),
];
const text = (code: string, language: Language) => tokens(code, language).map(([, t]) => t).join("");
/** The tokens of one kind. */
const of = (kind: string, code: string, language: Language) => tokens(code, language).flatMap(([k, t]) => (k === kind ? [t] : []));
/** Takes HTML back to the text a reader copies. */
const read = (html: string) =>
  html.replaceAll(/<\/?span[^>]*>/g, "").replaceAll("&lt;", "<").replaceAll("&gt;", ">").replaceAll("&quot;", '"').replaceAll("&amp;", "&");

describe("the text", () => {
  test("is the same after painting, in every language, even half typed", () => {
    const languages = new Set(samples.map(([l]) => l));
    for (const [language, code] of samples)
      for (let end = code.length; end >= 0; end -= Math.max(1, Math.floor(code.length / 60)))
        for (const l of end === code.length ? languages : [language]) expect(text(code.slice(0, end), l)).toBe(code.slice(0, end));
    expect(languages.size).toBeGreaterThan(7);
  });
  test("cannot become markup", () => {
    const nasty = `<img src=x onerror="alert(1)"> </span><script>&amp;"'--[[ ]] \u{1f9df} \ud800`;
    for (const l of ["rust", "nerve", "lua", "sql", "json", "toon", "sh", "usage", "diagram", "tree", "code"] as const) {
      const html = paint(nasty, l);
      expect(html.replaceAll(/<span class="tk-[a-z]">|<\/span>/g, "")).not.toMatch(/[<>"]/);
      expect(read(html)).toBe(nasty);
    }
  });
});

describe("the colours", () => {
  test("Lua", () => {
    const code = `local x = io.open("a--b"):read 'l' -- "note"\nfor i = 1, .5 do f { nil } end --[[ two\nlines ]] y = [[raw]]`;
    expect(of("k", code, "lua")).toEqual(["local", "for", "do", "end"]);
    expect(of("s", code, "lua")).toEqual(['"a--b"', "'l'", "[[raw]]"]);
    expect(of("c", code, "lua")).toEqual(['-- "note"', "--[[ two\nlines ]]"]);
    expect(of("f", code, "lua")).toEqual(["open", "read", "f"]);
    expect(of("n", code, "lua")).toEqual(["1", ".5", "nil"]);
  });
  test("SQL, and SQLite's own commands", () => {
    const code = `select count(*), "a b" from t where x like '--it''s' and count > 7.5; -- done`;
    expect(of("k", code, "sql")).toEqual(["select", "from", "where", "like", "and"]);
    expect(of("f", code, "sql")).toEqual(["count"]);
    expect(of("s", code, "sql")).toEqual(["'--it''s'"]);
    expect(of("c", code, "sql")).toEqual(["-- done"]);
    // In a query, `--` would start a comment.
    expect(of("a", ".import --csv /data/quakes.csv quakes", "sql")).toEqual(["--csv"]);
    expect(of("c", ".import --csv /data/quakes.csv quakes", "sql")).toEqual([]);
  });
  test("Rust", () => {
    const code = `#[derive(Debug)]\npub fn go<'a>(x: &'a u64) -> Result<Lease, u8> { let c = 'x'; assert!(c != "\\"//"); MAX_LEN } // end`;
    expect(of("k", code, "rust")).toEqual(["pub", "fn", "let"]);
    expect(of("t", code, "rust")).toEqual(["u64", "Result", "Lease", "u8"]);
    expect(of("s", code, "rust")).toEqual(["'x'", '"\\"//"']);
    expect(of("a", code, "rust")).toEqual(["#[derive(Debug)]", "'a", "'a"]);
    expect(of("f", code, "rust")).toEqual(["go", "assert!"]);
    expect(of("n", code, "rust")).toEqual(["MAX_LEN"]);
    expect(of("c", code, "rust")).toEqual(["// end"]);
  });
  test("Nerve, whose words are names where a field has them", () => {
    const code = `record Key { key: Text, effect: u64 }\nmethod run() -> page<Key> { effect R1; idempotency key; }`;
    expect(of("k", code, "nerve")).toEqual(["record", "method", "effect", "idempotency", "key"]);
    expect(of("n", code, "nerve")).toEqual(["R1"]);
    expect(of("f", code, "nerve")).toEqual(["run"]);
  });
  test("a shell", () => {
    const code = "fos zone exec dev -- cargo test --locked && echo \"$HOME\" $PATH # done";
    expect(of("f", code, "sh")).toEqual(["fos", "cargo", "echo"]);
    expect(of("a", code, "sh")).toEqual(["--locked"]);
    expect(of("n", code, "sh")).toEqual(["$PATH"]);
    expect(of("c", code, "sh")).toEqual(["# done"]);
  });
  test("JSON tells names from values", () => {
    expect(of("a", `{"a": "b", "c": [1, true]}`, "json")).toEqual(['"a"', '"c"']);
    expect(of("s", `{"a": "b", "c": [1, true]}`, "json")).toEqual(['"b"']);
    expect(of("n", `{"a": "b", "c": [1, true]}`, "json")).toEqual(["1", "true"]);
  });
  test("a few words in a sentence", () => {
    expect(inline("Cx")).toBe('<span class="tk-t">Cx</span>');
    expect(inline("LEASE_HELD")).toBe('<span class="tk-n">LEASE_HELD</span>');
    expect(inline("fos lease why")).toBe('<span class="tk-f">fos</span> lease why');
    // Names, paths and the plan's own identifiers have no parts to tell apart.
    for (const plain of ["blockd", "crates/frame/fos-boot/src", "aarch64-unknown-frankenos", "GFT.04", "UCR-24"]) expect(inline(plain)).toBe(plain);
  });
});

describe("the language of a block", () => {
  test("is found for every one in the plan", () => {
    const found = blocks.map((b) => named(b.tag) ?? guess(b.code));
    expect(found.length).toBeGreaterThan(10);
    expect(found).not.toContain("code");
    expect(new Set(found)).toEqual(new Set(["diagram", "sh", "nerve", "tree", "toon", "json", "usage"]));
  });
  test("is taken from its name first", () => {
    expect(named("rs")).toBe("rust");
    expect(named("lua")).toBe("lua");
    expect(named("")).toBeUndefined();
    expect(named("constructor")).toBeUndefined();
  });
});
