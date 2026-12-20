import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { fromHex } from "../src/bytes.js";
import { CommentCollector, CommentMap, type CommentText, Comments } from "../src/comments.js";
import { loadZlibDictionaries } from "../src/explorexml.js";

// testdata/comments.json is written by integration/comment_vectors.py from the Python
// s7commplus client, with made-up preset dictionaries in testdata/comment_dicts.
const vectors = JSON.parse(readFileSync(new URL("../../testdata/comments.json", import.meta.url), "utf8"));
const dicts = loadZlibDictionaries(fileURLToPath(new URL("../../testdata/comment_dicts", import.meta.url)));

interface Description {
  languages_present: string[];
  entries: [string, [string, string][]][] | null;
  queries:
    | {
        name: string;
        languages: [string, string][] | null;
        find: string | null;
        find_in: Record<string, string | null> | null;
      }[]
    | null;
}

const pairs = (t: CommentText[]) => t.map((x) => [x.language, x.text]);

function check(label: string, c: Comments, want: Description): void {
  assert.deepEqual(c.languagesPresent, want.languages_present ?? [], `${label}: languages`);
  assert.deepEqual(
    c.names().map((n) => [n, pairs(c.texts(n))]),
    want.entries ?? [],
    `${label}: entries`,
  );
  for (const q of want.queries ?? []) {
    assert.deepEqual(pairs(c.languages(q.name)), q.languages ?? [], `${label}: languages(${q.name})`);
    assert.equal(c.find(q.name) ?? null, q.find, `${label}: find(${q.name})`);
    for (const [language, text] of Object.entries(q.find_in ?? {})) {
      assert.equal(c.find(q.name, language) ?? null, text, `${label}: find(${q.name}, ${language})`);
    }
  }
}

test("comments collect and resolve as Python's", () => {
  for (const c of vectors.cases) {
    let comments: Comments | undefined;
    let err: unknown;
    try {
      const collector = new CommentCollector(dicts);
      collector.add(fromHex(c.payload));
      comments = collector.resolve(c.max_comments, c.max_depth);
    } catch (e) {
      err = e;
    }
    if (c.error !== null && c.error !== undefined) {
      assert.notEqual(err, undefined, `${c.name}: no error, want ${c.error}`);
      continue;
    }
    assert.equal(err, undefined, `${c.name}: ${String(err)}`);
    check(c.name, comments!, c);
  }
  (vectors.comments as Description[]).forEach((d, i) => {
    const m = new CommentMap();
    for (const [name, texts] of d.entries ?? [])
      m.set(
        name,
        texts.map(([language, text]) => ({ language, text })),
      );
    check(`comments ${i}`, new Comments(m), d);
  });
});
