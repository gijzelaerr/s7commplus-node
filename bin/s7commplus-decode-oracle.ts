#!/usr/bin/env node
// The decoder oracle of the s7commplus-lean conformance corpus: reads `KIND HEX` lines on stdin and answers each
// with `ok RESULT CONSUMED` or `err`, as s7commplus-lean's DecodeMain does.
import { createInterface } from "node:readline";
import { answerLine } from "../src/oracle.js";

const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
const out: string[] = [];
for await (const line of lines) {
  out.push(await answerLine(line));
  if (out.length >= 512) {
    process.stdout.write(out.join("\n") + "\n");
    out.length = 0;
  }
}
if (out.length > 0) process.stdout.write(out.join("\n") + "\n");
