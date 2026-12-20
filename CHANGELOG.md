# Changelog

## Unreleased

- The S7CommPlus codecs, ported from s7commplus-go: every decoder kind of the s7commplus-lean conformance corpus
  (44 kinds) passes, and the V1 SessionKey blob and legitimation match s7commplus-python's recorded answers.
- The client and the `s7commplus-cli` command: plain V1, V1 SessionKey and TLS sessions with legitimation, reads and
  writes by address, tag name and typed value, subscriptions, alarms, CPU state and control, the clock,
  identification, block properties, program objects, EXPLORE XML, comments, reconnect and auto-reconnect, tested
  against the s7commplus-python emulator.
