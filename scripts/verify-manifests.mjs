#!/usr/bin/env node
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const FORBIDDEN_PATH_RE = /(?:^|[/\\])\.\.(?:[/\\]|$)|^[a-zA-Z]:[/\\]|^[/\\]/;

export function verifyManifest(baseDir, manifestName = 'SHA256SUMS.txt', { allowExtra = [] } = {}) {
  const manifestPath = path.join(baseDir, manifestName);
  if (!fs.existsSync(manifestPath)) {
    throw new Error(`Manifest missing: ${manifestPath}`);
  }
  const stat = fs.lstatSync(manifestPath);
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new Error(`Manifest is not a regular file: ${manifestPath}`);
  }

  const lines = fs.readFileSync(manifestPath, 'utf8').split(/\r?\n/).filter((l) => l.trim().length > 0);
  const seen = new Set();
  const realBase = fs.realpathSync(baseDir);
  let ok = 0;
  const errors = [];

  for (let i = 0; i < lines.length; i++) {
    const match = /^([0-9a-fA-F]{64})\s+\*?(.+)$/.exec(lines[i].trim());
    if (!match) {
      errors.push(`Line ${i + 1}: malformed manifest entry`);
      continue;
    }
    const expectedHash = match[1].toLowerCase();
    const rel = match[2].trim().replace(/\\/g, '/');
    if (rel.length === 0 || rel.includes('\0') || FORBIDDEN_PATH_RE.test(rel)) {
      errors.push(`Line ${i + 1}: unsafe path rejected: ${rel}`);
      continue;
    }
    if (rel === manifestName) {
      errors.push(`Line ${i + 1}: circular self-reference rejected: ${rel}`);
      continue;
    }
    if (seen.has(rel)) {
      errors.push(`Line ${i + 1}: duplicate manifest entry: ${rel}`);
      continue;
    }
    seen.add(rel);

    const target = path.join(baseDir, ...rel.split('/'));
    if (!fs.existsSync(target)) {
      errors.push(`Missing file: ${rel}`);
      continue;
    }
    const tstat = fs.lstatSync(target);
    if (tstat.isSymbolicLink() || !tstat.isFile()) {
      errors.push(`Non-regular file or symlink rejected: ${rel}`);
      continue;
    }
    const realTarget = fs.realpathSync(target);
    if (!realTarget.startsWith(realBase + path.sep)) {
      errors.push(`Path escapes root directory: ${rel}`);
      continue;
    }
    const actualHash = crypto.createHash('sha256').update(fs.readFileSync(target)).digest('hex');
    if (actualHash !== expectedHash) {
      errors.push(`SHA-256 mismatch: ${rel} (expected ${expectedHash}, got ${actualHash})`);
      continue;
    }
    ok += 1;
  }

  return { ok, total: lines.length, errors, entries: seen, allowExtra };
}

function main() {
  const args = process.argv.slice(2);
  const targetRoot = args[0] ? path.resolve(args[0]) : ROOT;
  const top = verifyManifest(targetRoot, 'SHA256SUMS.txt');
  const bp = verifyManifest(path.join(targetRoot, 'builder-pack'), 'SHA256SUMS.txt');
  const ok = top.errors.length === 0 && bp.errors.length === 0;
  console.log(
    JSON.stringify(
      {
        valid: ok,
        root: { ok: top.ok, total: top.total, errors: top.errors },
        builder_pack: { ok: bp.ok, total: bp.total, errors: bp.errors },
      },
      null,
      2,
    ),
  );
  process.exit(ok ? 0 : 1);
}

if (path.resolve(process.argv[1] || '') === fileURLToPath(import.meta.url)) {
  main();
}
