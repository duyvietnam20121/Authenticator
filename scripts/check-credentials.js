#!/usr/bin/env node
/* eslint-env node */
// Checks that a credentials.ts has a non-empty value for every API key the
// production build needs, and says WHICH ones are missing. It never prints a
// value, only the field names, so it is safe to run in CI logs.
//
// Usage:
//   node scripts/check-credentials.js [path]      default: src/models/credentials.ts
//   gpg --decrypt scripts/credentials.ts.gpg | node scripts/check-credentials.js -
//
// scripts/build.sh only reports "Missing info in credentials.ts" without
// saying what is wrong; this is the readable version of that same check.
"use strict";

const fs = require("fs");

const FIELDS = [
  ["drive", "client_id"],
  ["drive", "client_secret"],
  ["dropbox", "client_id"],
  ["onedrive", "client_id"],
  ["onedrive", "client_secret"],
];

const source = process.argv[2] || "src/models/credentials.ts";
const label = source === "-" ? "stdin" : source;

let buffer;
try {
  buffer = fs.readFileSync(source === "-" ? 0 : source);
} catch (error) {
  console.error(`Error: cannot read ${label}: ${error.message}`);
  process.exit(1);
}

const problems = [];

// A file saved as UTF-16 (PowerShell's `>` redirect, "Unicode" in Notepad)
// has a NUL byte after every character and cannot be parsed as text.
if (buffer.includes(0)) {
  problems.push(
    "The file contains NUL bytes: it looks like UTF-16. Re-save it as UTF-8 " +
      "(for example in VS Code: 'Save with Encoding' -> 'UTF-8') and encrypt it again."
  );
}

const text = buffer.toString("utf8").replace(/^\uFEFF/, "");

console.log(`Checking ${label}:`);
let missing = 0;
for (const [block, field] of FIELDS) {
  const blockMatch = new RegExp(`\\b${block}\\s*:\\s*\\{([^}]*)\\}`).exec(text);
  const fieldMatch = blockMatch
    ? new RegExp(`\\b${field}\\s*:\\s*"([^"]*)"`).exec(blockMatch[1])
    : null;
  const ok = Boolean(fieldMatch && fieldMatch[1].trim() !== "");
  if (!ok) missing++;
  console.log(`  ${(block + "." + field).padEnd(22)} ${ok ? "OK" : "EMPTY or missing"}`);
}

if (missing > 0) {
  problems.push(
    `${missing} of ${FIELDS.length} values are empty or missing. Fill in every ` +
      'value (use any placeholder string for a service you do not use), then ' +
      "encrypt the file again and replace scripts/credentials.ts.gpg."
  );
}

if (problems.length > 0) {
  console.error("");
  for (const problem of problems) {
    console.error(`Error: ${problem}`);
  }
  process.exit(1);
}

console.log("All credentials present.");