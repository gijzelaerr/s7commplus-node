# s7commplus-node

[![CI](https://github.com/gijzelaerr/s7commplus-node/actions/workflows/ci.yml/badge.svg)](https://github.com/gijzelaerr/s7commplus-node/actions/workflows/ci.yml)

A native TypeScript implementation of the Siemens S7CommPlus protocol of S7-1200 and S7-1500 PLCs, for Node.js. No
native add-ons and no runtime dependencies outside Node's standard library.

> [!WARNING]
> This is an unofficial implementation, not a Siemens product. It is under construction: the protocol codecs pass
> the [s7commplus-lean](https://github.com/gijzelaerr/s7commplus-lean) conformance corpus, the client is being
> ported. Use it only with an isolated, non-safety-critical controller.

## Install

```console
npm install @gijzelaerr/s7commplus
```

## Status

- Every decoder kind of the s7commplus-lean conformance corpus (`CORPUS_KINDS`, 44 kinds) passes: VLQ numbers,
  PValues, object trees, notifications, alarms, session setup replies, read and write replies, I&M records, CPU
  state, block properties, program objects, TIA comments and interfaces, zlib preset-dictionary streams, and the
  V1 SessionKey and PLCSIM primitives.
- The V1 SessionKey blob and legitimation match the answers recorded from s7commplus-python.
- Next: the TCP/TPKT/COTP transport, TLS inside COTP, sessions and the client, tested against the
  [s7commplus-python](https://github.com/gijzelaerr/s7commplus-python) emulator like the other ports.

## Documentation

- [Contributing](CONTRIBUTING.md): tests and the conformance corpus
- [Changelog](CHANGELOG.md)

## Related projects

This project is one of a family of open-source Siemens S7 libraries and tools:

**Classic S7 (S7-300/400, and PUT/GET on S7-1200/1500)**

- [python-snap7](https://github.com/gijzelaerr/python-snap7): Python client, server emulator and tools (`pip install python-snap7`).
- [s7-lean](https://github.com/gijzelaerr/s7-lean): Lean 4 implementation with machine-checked codec properties; its conformance corpus checks python-snap7.

**S7CommPlus (S7-1200/1500)**

- [s7commplus-python](https://github.com/gijzelaerr/s7commplus-python): Python client and server emulator (`pip install s7commplus`); the behavioural reference for the other implementations.
- [s7commplus-lean](https://github.com/gijzelaerr/s7commplus-lean): Lean 4 implementation with machine-checked codec properties; its conformance corpus checks the other implementations.
- [s7commplus-c](https://github.com/gijzelaerr/s7commplus-c): C11 client with a header-only C++17 wrapper.
- [s7commplus-go](https://github.com/gijzelaerr/s7commplus-go): Go client.
- [s7commplus-rust](https://github.com/gijzelaerr/s7commplus-rust): Rust client.
- [s7commplus-java](https://github.com/gijzelaerr/s7commplus-java): Java client.

**Applications, research and test material**

- [ha-s7](https://github.com/gijzelaerr/ha-s7): Home Assistant integration built on python-snap7 and s7commplus-python.
- [s7-ground-truth](https://github.com/gijzelaerr/s7-ground-truth): TIA Portal test project with expected values, for checking S7 client libraries against real PLCs.
- [s7commplus-research](https://github.com/gijzelaerr/s7commplus-research): Research behind the V1 SessionKey implementation of s7commplus-python.

## License

MIT; see [LICENSE](LICENSE). The V1 SessionKey code in `src/sessionkey/` derives from HarpoS7 (MIT) and carries its
notice.
