import assert from "node:assert/strict";
import { test } from "node:test";
import { decodeValue } from "../src/value.js";

// As in attribute 7921 of a PLC's CPU object.
test("a type-safe BLOB with flags 0 holds members up to the key 0", () => {
  const members = "8e39001400008e3a00140002aabb";
  const data = Buffer.from(`00148e38000000000000000000${members}00`, "hex");
  const [v, consumed] = decodeValue(data);
  assert.equal(consumed, data.length);
  assert.equal(v.blobRoot, 1848);
  assert.equal(Buffer.from(v.raw).toString("hex"), members);
  assert.deepEqual(Buffer.from(v.encode()), data);
  for (let n = 0; n < data.length; n++) assert.throws(() => decodeValue(data.subarray(0, n)));
});
