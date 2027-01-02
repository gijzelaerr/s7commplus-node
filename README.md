# s7commplus-node

[![CI](https://github.com/gijzelaerr/s7commplus-node/actions/workflows/ci.yml/badge.svg)](https://github.com/gijzelaerr/s7commplus-node/actions/workflows/ci.yml)

A native TypeScript implementation of the Siemens S7CommPlus protocol of S7-1200 and S7-1500 PLCs, for Node.js. No
native add-ons and no runtime dependencies outside Node's standard library.

> [!WARNING]
> This is an unofficial implementation, not a Siemens product. It has been tested against the s7commplus-python
> emulator and, for reads only, against real S7-1200 and S7-1500 CPUs. Use it only with an isolated, non-safety-critical controller.

## Install

```console
npm install @gijzelaerr/s7commplus
```

## Quick start

```ts
import { Client } from "@gijzelaerr/s7commplus";

const client = await Client.connect("192.168.1.10", 102);
try {
  const data = await client.readDB(1, 0, 4);
  await client.writeDB(1, 0, Uint8Array.of(1, 2, 3, 4));
  console.log(await client.readValue("Motor.speed")); // a tag, struct or array by name
  await client.writeValue("Motor.enabled", true);
} finally {
  await client.close();
}
```

In TypeScript, and in Node 24 and later, `await using client = await Client.connect(…)` closes the client at the end of
the block instead.

Over TLS (S7CommPlus V2/V3), pin the PLC certificate or give its CA, and legitimate with the PLC password:

```ts
const client = await Client.connect("192.168.1.10", 102, {
  tls: { certFingerprint: Buffer.from("…sha-256 of the certificate…", "hex") },
  password: "secret",
});
```

## Subscriptions and alarms

A subscription lets the PLC send values when they change, at most once per cycle. Tag names are resolved to addresses
first; a notification names each item by its place in the list, from 1:

```ts
const tags = ["Motor.speed", "Motor.enabled"];
const symbols = (await client.symbols()).filter((s) => tags.includes(s.name));
await client.subscribe(
  symbols.map((s) => subscriptionItemOf(symbolAddress(s))),
  { cycle: 500 }, // ms
);
for await (const notification of client.notifications()) {
  for (const item of notification.items) {
    const symbol = symbols[item.reference - 1]!;
    if (itemFailed(item)) console.log(symbol.name, "could not be read");
    else console.log(symbol.name, decodeTagValue(symbol.softDatatype, item.value.bytes()));
  }
}
```

The first notification holds every item, later ones only those that changed. Reads and writes can go on during the
loop. It ends when the client closes or the last subscription is deleted (`unsubscribe`), and
`notifications({ signal })` takes an `AbortSignal`. After a dropped connection it throws a `ConnectionError`: call
`reconnect()` and then `resubscribe()`, which gives the new ids, and start a new loop. Auto-reconnect does not do this
for you. `receiveNotification(timeout)` waits for a single notification.

Alarms work the same way, with their texts in the languages asked for (Windows language ids):

```ts
console.log(await client.readAlarms([1033])); // the pending ones
await client.subscribeAlarms({ languages: [1033] });
for await (const event of client.alarmEvents({ languages: [1033] })) {
  for (const alarm of event.alarms) console.log(alarm.state, alarm.texts.get(1033)?.alarmText);
}
```

## Errors

Every error is an `S7CommPlusError`. `ConnectionError` and `TimeoutError` mean that the session is gone or, for a wait
for a notification, that none came; `PLCError` that the PLC refused a request, with the code in a `ReturnValueError`
and the refused items of a batch in a `WriteError`.

## Command line

The command-line client takes the same options:

```console
npx s7commplus-cli 192.168.1.10 102 info
npx s7commplus-cli --pin SHA256HEX --password secret 192.168.1.10 102 read-value Motor.speed
```

## Status

- Sessions: plain V1, V1 SessionKey (key families 00 and 01, with key probing for a PLC that names only its family
  or no key, and renewal every 25 minutes), V2/V3 over TLS inside COTP with certificate pinning or a CA, and password
  legitimation (the legacy and the new exchange, with an optional user name).
- Operations: DB and area reads and writes, multi-item reads and writes split by item count and request size, reads
  and writes by tag name and typed values of tags, structs and arrays, browsing data blocks, symbols and type
  information, data subscriptions, alarms, CPU state, RUN/STOP, the PLC clock, I&M identification, block properties,
  program objects, EXPLORE XML and TIA comments, session and device information, reconnect, resubscribe and
  auto-reconnect.
- Also text lists and alarm classes, the program's folders, cycle time, memory and limits of the CPU, data block
  snapshots, trace jobs and block watches. Loading a snapshot and installing jobs change the PLC, and have only run
  against the emulator with this client.
- Every decoder kind of the s7commplus-lean conformance corpus (`CORPUS_KINDS`) passes.
- Request bytes, alarm decodes, typed values and comments match s7commplus-python's (vectors in `testdata/`), and the
  CLI passes the integration checks of the other ports against the s7commplus-python emulator: whole and split
  replies, V1 SessionKey sessions (S7-1200, S7-1500 and S7-PLCSIM's family 03), TLS and legitimation.
- The preset dictionaries for compressed metadata are LGPL and not shipped: `loadZlibDictionaries(dir)` loads them,
  for example from s7commplus-python's `s7commplus/zlib_dicts`.

## Documentation

- [Contributing](CONTRIBUTING.md): tests and the conformance corpus
- [Changelog](CHANGELOG.md)

## Feedback

Tried it on a real PLC? [Tell us how it went](https://github.com/gijzelaerr/s7commplus-node/issues/new?template=plc-report.yml),
also when everything worked: it shows which CPUs and firmware versions the library works with. For anything that
fails, open a [bug report](https://github.com/gijzelaerr/s7commplus-node/issues/new?template=bug.yml).

## Related projects

This project is one of a family of open-source Siemens S7 libraries and tools:

**Classic S7 (S7-300/400, and PUT/GET on S7-1200/1500)**

- [python-snap7](https://github.com/gijzelaerr/python-snap7): Python client, server emulator and tools (`pip install python-snap7`).
- [s7-lean](https://github.com/gijzelaerr/s7-lean): Lean 4 implementation with machine-checked codec properties; its conformance corpus checks the other implementations.
- [s7-c](https://github.com/gijzelaerr/s7-c): C11 client, server and tools with a header-only C++17 wrapper.
- [s7-go](https://github.com/gijzelaerr/s7-go): Go client, server and tools.
- [s7-rust](https://github.com/gijzelaerr/s7-rust): Rust client, server and tools.
- [s7-java](https://github.com/gijzelaerr/s7-java): Java client, server and tools.
- [s7-dotnet](https://github.com/gijzelaerr/s7-dotnet): C# client, server and tools for .NET.
- [s7-node](https://github.com/gijzelaerr/s7-node): TypeScript client, server and tools for Node.js.

**S7CommPlus (S7-1200/1500)**

- [s7commplus-python](https://github.com/gijzelaerr/s7commplus-python): Python client and server emulator (`pip install s7commplus`); the behavioural reference for the other implementations.
- [s7commplus-lean](https://github.com/gijzelaerr/s7commplus-lean): Lean 4 implementation with machine-checked codec properties; its conformance corpus checks the other implementations.
- [s7commplus-c](https://github.com/gijzelaerr/s7commplus-c): C11 client with a header-only C++17 wrapper.
- [s7commplus-go](https://github.com/gijzelaerr/s7commplus-go): Go client.
- [s7commplus-rust](https://github.com/gijzelaerr/s7commplus-rust): Rust client.
- [s7commplus-java](https://github.com/gijzelaerr/s7commplus-java): Java client.
- [s7commplus-dotnet](https://github.com/gijzelaerr/s7commplus-dotnet): C# client for .NET.

**Other S7CommPlus libraries**

- [S7CommPlusDriver](https://github.com/thomas-v2/S7CommPlusDriver) (C#, LGPL-3.0) by Thomas Wiens: much of the public knowledge of the protocol comes from it and from his Wireshark dissector, including ids and the zlib preset dictionaries that the libraries above use.
- [dotnetprojects/S7CommPlusDriver](https://github.com/dotnetprojects/S7CommPlusDriver) (C#, LGPL-3.0): a further developed version of it, with text lists, trace jobs and an online block view among its additions.
- [node-projects/s7commplus](https://github.com/node-projects/s7commplus) (TypeScript, LGPL-3.0): a port of that version to Node.js.
- [S7CommRust](https://github.com/sullibar/S7CommRust) (Rust, LGPL-3.0): a port of S7CommPlusDriver to Rust.
- [HarpoS7](https://github.com/bonk-dev/HarpoS7) (C#, MIT): the authentication of PLCs without TLS; the V1 SessionKey code of the libraries above derives from it.

**Applications, research and test material**

- [ha-s7](https://github.com/gijzelaerr/ha-s7): Home Assistant integration built on python-snap7 and s7commplus-python.
- [s7-ground-truth](https://github.com/gijzelaerr/s7-ground-truth): TIA Portal test project with expected values, for checking S7 client libraries against real PLCs.
- [s7commplus-research](https://github.com/gijzelaerr/s7commplus-research): Research behind the V1 SessionKey implementation of s7commplus-python.

## License

MIT; see [LICENSE](LICENSE). The V1 SessionKey code in `src/sessionkey/` derives from HarpoS7 (MIT) and carries its
notice.
