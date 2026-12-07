#!/usr/bin/env node
// Read inventory JSON Lines and emit one summary only after all input validates.
import { stdin, stdout, stderr } from "node:process";
import { TextDecoder } from "node:util";

const MAX_BYTES = 8 * 1024 * 1024;
const SHA256 = /^[0-9a-f]{64}$/u;
const ASSET_ID = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/u;

async function readBounded(stream) {
  let size = 0;
  const chunks = [];
  for await (const chunk of stream) {
    size += chunk.length;
    if (size > MAX_BYTES) throw new Error("input exceeds the 8 MiB lab limit");
    chunks.push(chunk);
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks));
}

function summarize(text) {
  const counts = { current: 0, stale: 0, unknown: 0 };
  const seen = new Set();
  let digest;
  const lines = text.split(/\r?\n/u);
  if (lines.at(-1) === "") lines.pop();
  if (lines.length === 0) throw new Error("no inventory records received");
  for (const [index, line] of lines.entries()) {
    let record;
    try { record = JSON.parse(line); } catch {
      throw new Error("invalid JSON on line " + (index + 1));
    }
    if (record === null || record.schema_version !== 1 || record.kind !== "inventory" ||
        typeof record.source_sha256 !== "string" || !SHA256.test(record.source_sha256) ||
        typeof record.asset_id !== "string" || !ASSET_ID.test(record.asset_id) ||
        typeof record.owner !== "string" || record.owner.trim() === "" ||
        typeof record.backup_status !== "string" ||
        !Object.hasOwn(counts, record.backup_status)) {
      throw new Error("invalid inventory contract on line " + (index + 1));
    }
    digest ??= record.source_sha256;
    if (record.source_sha256 !== digest || seen.has(record.asset_id)) {
      throw new Error("mixed source hashes or duplicate asset IDs");
    }
    seen.add(record.asset_id);
    counts[record.backup_status] += 1;
  }
  return {
    schema_version: 1, source_sha256: digest, total: seen.size,
    ...counts, needs_review: counts.stale + counts.unknown,
  };
}

try {
  const result = summarize(await readBounded(stdin));
  stdout.write(JSON.stringify(result) + "\n");
} catch (error) {
  stderr.write("backup_summary: " + error.message + "\n");
  process.exitCode = 1;
}
