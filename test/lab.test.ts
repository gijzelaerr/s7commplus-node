import assert from "node:assert/strict";
import { test } from "node:test";
import { BlockProperties, blockDetails } from "../src/blockprops.js";
import { fromHex } from "../src/bytes.js";
import { collectDataBlocks } from "../src/client.js";
import { exploreItems } from "../src/explore.js";
import { ProgramObject } from "../src/program.js";
import {
  AreaMarkers,
  IDBlockBlockNumber,
  IDNativeThePLCProgram,
  IDObjectVariableTypeName,
  IDTechnologyObjectClass,
  TypeUInt,
  TypeWString,
} from "../src/protocol.js";
import { accessSequence, collectTypeObjects, isBrowsedType, leaves } from "../src/symbols.js";
import { VartypeElement } from "../src/typeinfo.js";
import { Item, ItemKind } from "../src/tree.js";
import { scalarValue } from "../src/value.js";
import { parseXML } from "../src/xmltree.js";
import { ProcessAreas, rootSymbols } from "../src/tagcatalog.js";

// Findings of a read-only lab run on 2026-12-21: technology-object tags (#7) and the process areas in symbols (#8).

// The reply body to an EXPLORE of the type-information container, cut to the type object 0x92000029 of
// DB_AllTypes_Std, DB41 of a CPU 1512C-1 PN FW V2.9 (s7commplus tests/fixtures/s7_1500_db_alltypes_std.py, MIT),
// as s7commplus-go symbols_test.go holds it.
const typeInfoReply =
  "00a10000021984163000a38169001500a192000029837f2000a38169001500a38308000c80000003a38314000400a384" +
  "110005b0e8edbbdab3d1f328a38b5e00048750a38b5f000801a384630017000006068c07000487508c080004008c0900" +
  "040400a3831a00058cba9cf4cac3aeff94a3831c000b0001a3831d000400ab00e4020000800900000068c1e394018ac0" +
  "08000000000a000000d169765c028ac008010001000b000000d93d2358048ac008020002000c00000046ab9685068ac0" +
  "08040004000d00000060857f06338ac008080008000e00000044df7225378ac008100010000f000000ec587902348ac0" +
  "0811001100100000002ec4b4f9058ac00812001200110000002b26282e358ac00814001400120000005e5d919d078ac0" +
  "08160016001300000028963b63368ac0081a001a0014000000144de9a0328ac0081e001e0015000000bccae287318ac0" +
  "082600260016000000be81ecf4088ac0082e002e0000dc170000009fe1d70f308ac00832003200180000001af788b30c" +
  "8ac0083a003a00190000006cf6c90f0b8ac0083c003c001a0000000671078e408ac008400040001b0000000576cab909" +
  "8ac008480048001c000000dfee0d540a8ac0084a004a001d0000003658c2d2418ac0084e004e001e0000008374681e0e" +
  "8ac008560056001f000000bac33a9a428ac0085e005e0020000000551c6b1143cac00800000000660000006600000043" +
  "000002102938315c37393118133a31000000002100000057e8303d038ac00872007200220000001418c3443d8ac00874" +
  "00740000cc23000000475a42fa139ac008fe00000176000000760000002400000097c38741139ac0080a000c00760100" +
  "007601000025000000ee96fde43e9ac008fe000001820100008201000026000000ac79cd5f3e9ac0080a000c00820300" +
  "0082030000270000004d0ccab811cac008000000009a0300009a0300002900019200093a310000000000000000000000" +
  "00280000007350b4f001aac008000000009e0300009e030000000000000a00000029000000e75b747d05aac008000000" +
  "00a0030000a0030000feffffff0500000000d02a0000001960e9b305bac00800000000aa030000aa0300000000000006" +
  "000000000000000000000000000000000000000000000000000000030000000200000000000000000000000000000000" +
  "0000002b00000003cff60b13aac00808000a00b6030000b603000000000000020000002c0000002ded992201bac00800" +
  "000000ca030000ca030000000000000f0000000000000000000000000000000000000000000000000000000500000003" +
  "000000000000000000000000000000000000002d000000467bef0b058ac008ce03ce030000ac011e0576426f6f6c0005" +
  "7642797465000576576f726400067644576f72640006764c576f726400057653496e740006765553496e74000476496e" +
  "7400057655496e7400057644496e740006765544496e740005764c496e74000676554c496e740005765265616c000676" +
  "4c5265616c000776533554696d6500057654696d650006764c54696d6500057644617465000476546f640005764c546f" +
  "6400037644740004764c647400047644746c000576436861720006765743686172000776537472696e67000976537472" +
  "696e67313000087657537472696e67000a7657537472696e673130000776537472756374000561426f6f6c000461496e" +
  "74000661496e743264000761537472696e67000761426f6f6c326400086141667465723264000000a2a200000000";

test("symbols lists the process areas after the data blocks", () => {
  const types = collectTypeObjects(exploreItems(fromHex(typeInfoReply), false, false));
  assert.deepEqual(
    types.map((t) => t.relationID),
    [0x92000029],
  );
  // The same members, standing in for the type object of the marker area
  types.push({ ...types[0]!, relationID: 0x90030000 });
  const lines = [
    ...rootSymbols("DB41", 0x8a0e0029, 0x92000029, types),
    ...rootSymbols("MArea", 82, 0x90030000, types),
  ].map((s) => `${s.name} ${accessSequence(s.area, s.lids)} ${s.softDatatype}`);
  const half = lines.length / 2;
  assert.ok(lines.length > 0 && Number.isInteger(half));
  assert.ok(lines.slice(0, half).every((l) => l.startsWith("DB41.")));
  assert.ok(lines.slice(half).every((l) => l.startsWith("MArea.")));
  assert.ok(lines.includes("MArea.vBool 52.9 1"), lines.join("\n"));
});

test("the process areas are s7commplus typeinfo.PROCESS_AREAS", () => {
  assert.deepEqual(
    ProcessAreas.map((a) => [a.name, a.area, a.typeInfo]),
    [
      ["IArea", 80, 0x90010000],
      ["QArea", 81, 0x90020000],
      ["MArea", 82, 0x90030000],
      ["S7Timers", 84, 0x90050000],
      ["S7Counters", 83, 0x90060000],
    ],
  );
  assert.equal(ProcessAreas.find((a) => a.name === "MArea")!.area, AreaMarkers);
});

test("a technology object's DB is a data block", () => {
  // The SpeedAxis of a CPU 1512SP F-1 PN FW V4.1.6: DB 333, ClassId 4600, type info 0x02040035 (lab, 2026-12-17)
  const o = new ProgramObject(0x8a0e014d, IDTechnologyObjectClass);
  assert.ok(o.isDataBlock());
  assert.equal(o.number(), 333);
  assert.ok(!new ProgramObject(0x02040035, IDTechnologyObjectClass).isDataBlock());

  const items = [
    new Item({ kind: ItemKind.ObjectStart, relationID: IDNativeThePLCProgram }),
    new Item({ kind: ItemKind.ObjectStart, relationID: 0x8a0e014d, classID: IDTechnologyObjectClass }),
    new Item({
      kind: ItemKind.Attribute,
      id: IDObjectVariableTypeName,
      value: scalarValue(TypeWString, new TextEncoder().encode("SpeedAxis_1")),
    }),
    new Item({
      kind: ItemKind.Attribute,
      id: IDBlockBlockNumber,
      value: scalarValue(TypeUInt, Uint8Array.of(0x01, 0x4d)),
    }),
    new Item({ kind: ItemKind.ObjectEnd }),
    new Item({ kind: ItemKind.ObjectEnd }),
  ];
  assert.deepEqual(collectDataBlocks(items), [{ relationID: 0x8a0e014d, name: "SpeedAxis_1", number: 333 }]);
});

test("a technology object's block properties", () => {
  const p = new BlockProperties(IDTechnologyObjectClass);
  assert.equal(p.blockType(), "DB");
  p.typeInfoRID = 0x02040035;
  assert.equal(p.dataBlockKind(), "technology_object");
  p.typeInfoRID = 0x02050087; // an F-runtime instance DB
  assert.equal(p.dataBlockKind(), "instance");
  const d = blockDetails(
    new BlockProperties(IDTechnologyObjectClass),
    parseXML('<IdentES><DatablockType type="IDBofFBT" oftype="FBT" /></IdentES>'),
  );
  assert.equal(d.dataBlockKind, "technology_object");
  assert.equal(d.dataBlockType, "IDBofFBT");
});

test("browsed types are s7commplus typeinfo.SUPPORTED_SOFTDATATYPES", () => {
  const want = new Set([
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14, 19, 20, 22, 40, 48, 49, 50, 51, 52, 53, 54, 55, 61, 62, 64, 65, 66, 128,
    129, 130, 134, 144, 145, 146, 147, 148, 149, 150, 151, 152, 153, 154, 155, 156, 160, 161, 162, 163, 164, 168, 169,
    170, 171, 173, 174, 175, 192, 193, 195, 196, 197, 200, 201, 208, 209, 210,
  ]);
  for (let c = 0; c < 256; c++) assert.equal(isBrowsedType(c), want.has(c), `type ${c}`);
});

test("symbols leaves out a MultiFB member", () => {
  // A technology object's DB holds a MultiFB (21) member, as the SpeedAxis of a CPU 1512SP F-1 PN FW V4.1.6 does
  // (lab, 2026-12-21): s7commplus browse() does not list it.
  const types = collectTypeObjects(exploreItems(fromHex(typeInfoReply), false, false));
  const db = types[0]!;
  const first = db.vartypes[0]!;
  const header = Uint8Array.from(first.header);
  header.set([0x63, 0, 0, 0], 0);
  header[8] = 21;
  types[0] = {
    relationID: db.relationID,
    vartypes: [...db.vartypes, new VartypeElement(header, first.offsetInfo)],
    varnames: [...db.varnames, new TextEncoder().encode("axis")],
  };
  assert.ok(leaves(types, 0x92000029).some((l) => l.name === ".axis"));
  const listed = rootSymbols("DB41", 0x8a0e0029, 0x92000029, types);
  assert.ok(listed.length > 0);
  assert.ok(!listed.some((s) => s.name === "DB41.axis" || !isBrowsedType(s.softDatatype)));
});
