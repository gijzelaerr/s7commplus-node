import assert from "node:assert/strict";
import { Socket } from "node:net";
import { test } from "node:test";
import * as api from "../src/index.js";

test("the package exports the client, its options, values and errors, and nothing internal", () => {
  assert.deepEqual(Object.keys(api).sort(), [
    "AreaInputs",
    "AreaMarkers",
    "AreaOutputs",
    "AuthenticationError",
    "CPUState",
    "CertificateError",
    "Client",
    "ConnectionError",
    "Datatype",
    "DateTime",
    "Duration",
    "IntegrityError",
    "ItemKind",
    "LegitimationMode",
    "OperatingStateRequest",
    "PLCError",
    "ProtocolError",
    "ReturnValueError",
    "S7CommPlusError",
    "SoftDatatype",
    "TextLists",
    "TimeOfDay",
    "TimeoutError",
    "Value",
    "ValueKind",
    "ValueRangeError",
    "ValueTypeError",
    "WriteError",
    "alarmHMIInfo",
    "areaAddress",
    "arrayValue",
    "blobValue",
    "dbAddress",
    "decodeTagValue",
    "findBlock",
    "itemFailed",
    "loadZlibDictionaries",
    "scalarValue",
    "subscriptionItemOf",
    "symbolAddress",
    "watchPoint",
  ]);
});

test("a connection attempt that gets no answer is a TimeoutError", async (t) => {
  t.mock.method(Socket.prototype, "connect", function (this: Socket) {
    return this;
  });
  await assert.rejects(api.Client.connect("192.0.2.1", 102, { timeout: 20 }), api.TimeoutError);
});
