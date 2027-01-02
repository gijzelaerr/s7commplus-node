# Changelog

## Unreleased

- A V1 SessionKey session with a password echoes a SystemOMS version above 704 as 704. An S7-1200 on FW V4.7
  reports 897 and refuses the password otherwise (gijzelaerr/s7commplus-python#353, which reports it for a CPU 1214C).
  Tested against the emulator only, not on a PLC.
- The client asks the PLC for no ServerSession.Role. It asked for role 1, which TIA Portal uses, and
  an S7-1200 was reported to refuse one of the two while the other is connected
  (gijzelaerr/s7commplus-python#11). The `sessionRole` option asks for a role; 1 is the old behaviour.
- **Breaking:** the package exports only the client, its options and results, values and errors. The frame codecs, the
  `sessionkey` and `vlq` namespaces and the protocol constants are internal now. _Upgrade note:_ the datatype constants
  are in `Datatype` (`TypeInt` is `Datatype.Int`) and `SoftDatatype` (`SoftInt` is `SoftDatatype.Int`).
- **Breaking:** a TCP connection attempt that gets no answer throws a `TimeoutError` instead of a `ConnectionError`.
- `for await` reads notifications (`client.notifications()`) and alarms (`client.alarmEvents()`).
- `await using` closes the client.
- The README explains subscriptions, alarms and errors.
- With `tls.ca`, the PLC's certificate must also name the host connected to. Before, any certificate the CA signed was
  accepted for any host. _Upgrade note:_ use `tls.certFingerprint` for a certificate that does not name the host.
- `receiveNotification` and `receiveAlarms` no longer block other operations while they wait, and `close()` ends them
  with a `ConnectionError`.
- Reads and writes by name keep the data-block list and the type information instead of reading all of it again on
  every call, which took seconds on a real PLC. The client compares the named blocks with the PLC program before every
  write, before a read when the last comparison is older than the `tagCheckInterval` option (10 seconds by default),
  and after a reconnect. `refreshTagCatalog` reads everything again.
- `dbAddress`, `readDB` and `writeDB` refuse a data block number outside 1..65535, and offsets and sizes that are not
  whole numbers; such a number addressed another block or area.
- A read of many items or tags sends up to 8 of the requests it is split into at once instead of waiting for each
  reply. Reading 800 values from lab PLCs over a VPN went from 3232 to 750 ms on an S7-1512SP, 2999 to 453 ms on an
  S7-1511-1 (TLS) and 5924 to 2727 ms on an S7-1215C. The `maxParallel` option changes the number; 1 is the old
  behaviour. Writes still go one at a time.
- Decoding replies takes about half the CPU time.
- A reply in several fragments whose later fragments each carry only an HMAC of their own is accepted from an S7-1200
  only. S7-1500 controllers and S7-PLCSIM chain the HMACs of a reply, so theirs must.
- A read of a byte range whose answer is not the size that was asked for fails with a `ProtocolError`
  instead of returning the bytes.
- `readIdentification` works on a CPU with no project loaded. Such a CPU answers the I&M1 to I&M3 reads with empty
  records, which was an error; their fields are now undefined (gijzelaerr/s7commplus-python#352).
- New, as in s7commplus-python (gijzelaerr/s7commplus-python#357 to #365):
  - `SymbolInfo.declared` says whether a tag is retentive and what an HMI may do with it, `ProgramObject` and
    `BlockProperties` have `blockType()` (with SFB and SFC) and `isFailsafe()`, and `findBlock` finds a block by type and
    name or number.
  - `cycleTime`, `memoryUsage` and `communicationLimits`.
  - `takeSnapshot` reads every value of a data block at once; `loadSnapshot` and `resetToStartValues` write a snapshot or
    the start values back. They need the `sessionRole` option 1, and no S7-1200 is known to accept them.
  - `textLists`, `languages`, `alarmTexts` and `alarmClasses` read the texts the PLC holds, and `alarmHMIInfo` the class
    and priority of an alarm. `readAlarms`, `receiveAlarms` and `alarmEvents` fill in the texts of `lists`.
  - `programStructure` reads the folders the blocks are in.
  - `traces`, `storedTraces`, `createTrace`, `setTraceEnabled`, `deleteTrace` and `deleteStoredTrace`, and
    `createBlockWatch`, `receiveBlockWatchResult` and `deleteBlockWatch`. Installing jobs was never run on a PLC.
  - `s7commplus-cli` has commands for all of them, and `--session-role`.
- Alarm texts of system diagnostics alarms, such as `@3W%d@`, are filled in, and `%x` shows a negative integer as the
  unsigned number of its bytes.
- An array with the flags 0x20 is read, as an S7-1500 sends its project languages.
- `stationName` reads the CPU's name in the TIA project and `networkParameters` the IP address, subnet mask, router and
  PROFINET device name of its interface X1, as s7commplus-python does.
- A type-safe BLOB with flags 0, which attribute 7921 of a PLC's CPU object is, decodes. It made a read of every
  attribute of that object fail.

## 0.1.0 (2026-12-24)

First release on npm.

- V1 SessionKey sessions with S7-PLCSIM Advanced (key family 03): the 216-byte P-256 blob, the echoed
  ServerSessionVersion with the S7-1500's elements 315-318, no address-323 activation, every reply's IntegrityId
  after the body, the 284-byte legitimation answer and no key renewal, as s7commplus-python does.
- A failed automatic SessionKey renewal closes the session, as `renewalError` documents (s7commplus-go#21).
- The S7CommPlus codecs, ported from s7commplus-go: every decoder kind of the s7commplus-lean conformance corpus
  (44 kinds) passes, and the V1 SessionKey blob and legitimation match s7commplus-python's recorded answers.
- The client and the `s7commplus-cli` command: plain V1, V1 SessionKey and TLS sessions with legitimation, reads and
  writes by address, tag name and typed value, subscriptions, alarms, CPU state and control, the clock,
  identification, block properties, program objects, EXPLORE XML, comments, reconnect and auto-reconnect, tested
  against the s7commplus-python emulator.
- An S7-1200 that names no public key, as a CPU 1215C on FW V4.0 (6ES7 215-1HG40-0XB0) does, now
  connects: the client tries the bundled S7-1200 keys and signs with the key inside the SecurityKey
  blob, as s7commplus does (gijzelaerr/s7commplus-python#335). Checked on
  that CPU, read-only: the tag list and 20 tag values equal those of the Python client.
