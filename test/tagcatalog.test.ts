import assert from "node:assert/strict";
import { test } from "node:test";
import { ConnectionError, PLCError } from "../src/errors.js";
import { type DataBlock, TagCatalog, type TagSource } from "../src/tagcatalog.js";

/** A PLC program that records what is asked of it. Type 0x1000+n describes block n. */
class FakeProgram implements TagSource {
  blocks: DataBlock[] = [
    { relationID: 1, name: "A", number: 1 },
    { relationID: 2, name: "B", number: 2 },
  ];
  ids = new Map([
    [1, 0x1001],
    [2, 0x1002],
  ]);
  times = new Map([
    [0x1001, "t1"],
    [0x1002, "t2"],
  ]);
  silent = false; // does not answer for one type's time
  fail: Error | undefined;
  asked: string[] = [];

  private ask(what: string): void {
    this.asked.push(what);
    if (this.fail) throw this.fail;
  }
  async dataBlocks() {
    this.ask("list");
    return structuredClone(this.blocks);
  }
  async typeObjects() {
    this.ask("types");
    return { types: [], times: new Map(this.times) };
  }
  async typeIDs(areas: number[]) {
    this.ask(`ids[${areas.join(" ")}]`);
    return areas.map((area) => this.ids.get(area) ?? new PLCError("refused"));
  }
  async typeTime(id: number) {
    this.ask(`time${id.toString(16)}`);
    return this.silent ? undefined : this.times.get(id);
  }
}

const hour = 3_600_000;

function setup(): { f: FakeProgram; use: (name: string, generation: number, maxAge: number) => Promise<string> } {
  const f = new FakeProgram();
  const c = new TagCatalog(f);
  const use = async (name: string, generation: number, maxAge: number) => {
    f.asked = [];
    const { roots } = await c.use(generation, maxAge, (r) => r.name === name);
    assert.deepEqual(
      roots.map((r) => r.name),
      [name],
    );
    return f.asked.join(" ");
  };
  return { f, use };
}

test("the tag catalog compares only what a call needs", async () => {
  const { f, use } = setup();
  assert.equal(await use("A", 0, hour), "list types ids[1]");
  assert.equal(await use("A", 0, hour), "");
  assert.equal(await use("A", 0, 0), "list ids[1] time1001", "before a write");
  assert.equal(await use("B", 0, hour), "ids[2]");
  assert.equal(await use("MArea", 0, hour), "");
  assert.equal(await use("A", 1, hour), "list ids[1] time1001", "after a reconnect");
  assert.equal(await use("B", 1, hour), "ids[2] time1002", "the other block after a reconnect");
  assert.equal(await use("B", 1, hour), "");
  assert.equal(await use("A", 2, -1), "", "comparisons off");

  f.times.set(0x1001, "t1b");
  assert.equal(await use("A", 1, 0), "list ids[1] time1001 list types ids[1]", "changed type");
  f.ids.set(1, 0x1003);
  f.times.set(0x1003, "t3");
  assert.equal(await use("A", 1, 0), "list ids[1] list types ids[1]", "other type");
  f.blocks[1]!.name = "C";
  assert.equal(await use("C", 1, 0), "list list types ids[2]", "renamed block");
});

test("without a modification time, a comparison reads the whole type information", async () => {
  const { f, use } = setup();
  f.silent = true;
  await use("A", 0, 0);
  assert.equal(await use("A", 0, 0), "list ids[1] time1001 list types ids[1]");
  assert.equal(await use("A", 0, 0), "list ids[1] list types ids[1]");
  // The marker area has no type object until the program has a marker tag.
  assert.equal(await use("MArea", 0, 0), "list list types");
});

test("a failed comparison is not trusted", async () => {
  const { f, use } = setup();
  await use("A", 0, 0);
  f.fail = new ConnectionError("dropped");
  await assert.rejects(use("A", 1, hour), ConnectionError);
  f.fail = undefined;
  assert.notEqual(await use("A", 1, hour), "");
});
