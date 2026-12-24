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

Over TLS (S7CommPlus V2/V3), pin the PLC certificate or give its CA, and legitimate with the PLC password:

```ts
const client = await Client.connect("192.168.1.10", 102, {
  tls: { certFingerprint: Buffer.from("…sha-256 of the certificate…", "hex") },
  password: "secret",
});
```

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
- Every decoder kind of the s7commplus-lean conformance corpus (`CORPUS_KINDS`, 44 kinds) passes.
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

**Applications, research and test material**

- [ha-s7](https://github.com/gijzelaerr/ha-s7): Home Assistant integration built on python-snap7 and s7commplus-python.
- [s7-ground-truth](https://github.com/gijzelaerr/s7-ground-truth): TIA Portal test project with expected values, for checking S7 client libraries against real PLCs.
- [s7commplus-research](https://github.com/gijzelaerr/s7commplus-research): Research behind the V1 SessionKey implementation of s7commplus-python.

## License

MIT; see [LICENSE](LICENSE). The V1 SessionKey code in `src/sessionkey/` derives from HarpoS7 (MIT) and carries its
notice.
