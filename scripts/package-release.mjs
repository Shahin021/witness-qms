#!/usr/bin/env node
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const EXCLUDE_DIRS = new Set(['node_modules', '.git', '__pycache__', '.tmp', '.cache', 'dist-release']);
const EXCLUDE_FILES = new Set(['.DS_Store', 'Thumbs.db', 'desktop.ini']);

// Standard CRC32 lookup table (IEEE 802.3)
const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  CRC_TABLE[i] = c >>> 0;
}

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function sha256File(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

function assertNoForbiddenPath(rel) {
  if (!rel || rel.includes('\0') || rel.startsWith('/') || /^[a-zA-Z]:/.test(rel) || /(?:^|\/)\.\.(?:\/|$)/.test(rel)) {
    throw new Error(`Unsafe archive path rejected: ${rel}`);
  }
}

function collectFiles(baseDir, { excludeRelSet = new Set() } = {}) {
  const results = [];
  function walk(dir) {
    const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const ent of entries) {
      if (ent.isSymbolicLink()) {
        throw new Error(`Symlink rejected in release directory: ${path.join(dir, ent.name)}`);
      }
      const full = path.join(dir, ent.name);
      const rel = path.relative(baseDir, full).replace(/\\/g, '/');
      if (ent.isDirectory()) {
        if (EXCLUDE_DIRS.has(ent.name)) continue;
        walk(full);
      } else if (ent.isFile()) {
        if (EXCLUDE_FILES.has(ent.name)) continue;
        if (ent.name.endsWith('.tmp') || ent.name.endsWith('.lock')) continue;
        if (excludeRelSet.has(rel)) continue;
        assertNoForbiddenPath(rel);
        results.push({ rel, full });
      }
    }
  }
  walk(baseDir);
  results.sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0));
  return results;
}

function writeManifest(baseDir, manifestName, excludeRelSet = new Set()) {
  const files = collectFiles(baseDir, { excludeRelSet: new Set([...excludeRelSet, manifestName]) });
  const lines = files.map((f) => `${sha256File(f.full)}  ${f.rel}`);
  const manifestPath = path.join(baseDir, manifestName);
  fs.writeFileSync(manifestPath, lines.join('\n') + '\n', 'utf8');
  return { manifestPath, count: files.length, files };
}

function writeZip(zipPath, entries) {
  // Deterministic timestamp: 2026-01-01 00:00:00 DOS format
  const dosTime = 0x0000;
  const dosDate = ((2026 - 1980) << 9) | (1 << 5) | 1;

  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const { rel, full } of entries) {
    assertNoForbiddenPath(rel);
    const nameBuf = Buffer.from(rel, 'utf8');
    const raw = fs.readFileSync(full);
    const crc = crc32(raw);
    const compressed = zlib.deflateRawSync(raw, { level: 6 });

    // Local file header (30 bytes + name)
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4); // version needed
    lh.writeUInt16LE(0x0800, 6); // UTF-8 flag
    lh.writeUInt16LE(8, 8); // deflate
    lh.writeUInt16LE(dosTime, 10);
    lh.writeUInt16LE(dosDate, 12);
    lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(compressed.length, 18);
    lh.writeUInt32LE(raw.length, 22);
    lh.writeUInt16LE(nameBuf.length, 26);
    lh.writeUInt16LE(0, 28);
    localParts.push(lh, nameBuf, compressed);

    // Central directory header (46 bytes + name)
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(20, 4); // version made by
    ch.writeUInt16LE(20, 6); // version needed
    ch.writeUInt16LE(0x0800, 8); // UTF-8 flag
    ch.writeUInt16LE(8, 10); // deflate
    ch.writeUInt16LE(dosTime, 12);
    ch.writeUInt16LE(dosDate, 14);
    ch.writeUInt32LE(crc, 16);
    ch.writeUInt32LE(compressed.length, 20);
    ch.writeUInt32LE(raw.length, 24);
    ch.writeUInt16LE(nameBuf.length, 28);
    ch.writeUInt16LE(0, 30);
    ch.writeUInt16LE(0, 32);
    ch.writeUInt16LE(0, 34);
    ch.writeUInt16LE(0, 36);
    ch.writeUInt32LE(0, 38);
    ch.writeUInt32LE(offset, 42);
    centralParts.push(ch, nameBuf);

    offset += lh.length + nameBuf.length + compressed.length;
  }

  const centralSize = centralParts.reduce((acc, b) => acc + b.length, 0);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralSize, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  fs.mkdirSync(path.dirname(zipPath), { recursive: true });
  fs.writeFileSync(zipPath, Buffer.concat([...localParts, ...centralParts, eocd]));
}

function main() {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const version = pkg.version;
  const outDirArgIdx = process.argv.indexOf('--out-dir');
  const outDir = outDirArgIdx >= 0 && process.argv[outDirArgIdx + 1]
    ? path.resolve(process.argv[outDirArgIdx + 1])
    : path.join(ROOT, 'dist-release');

  fs.mkdirSync(outDir, { recursive: true });

  const bpDir = path.join(ROOT, 'builder-pack');
  const bpManifest = writeManifest(bpDir, 'SHA256SUMS.txt');

  // Exclude generated zips from root manifest and archive
  const excludeTop = new Set();
  for (const fn of fs.readdirSync(ROOT)) {
    if (fn.endsWith('.zip')) excludeTop.add(fn);
  }
  const topManifest = writeManifest(ROOT, 'SHA256SUMS.txt', excludeTop);

  const sourceZipPath = path.join(outDir, `QMS-Witness-v${version}.zip`);
  const sourceEntries = [
    ...topManifest.files,
    { rel: 'SHA256SUMS.txt', full: topManifest.manifestPath },
  ].sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0));
  writeZip(sourceZipPath, sourceEntries);

  const siteDir = path.join(ROOT, 'site');
  if (!fs.existsSync(path.join(siteDir, 'index.html'))) {
    throw new Error('site/index.html missing — run npm run build:site first');
  }
  const staticZipPath = path.join(outDir, `Witness-Static-Demo-v${version}.zip`);
  const staticEntries = collectFiles(siteDir);
  writeZip(staticZipPath, staticEntries);

  const result = {
    version,
    builder_pack_manifest_entries: bpManifest.count,
    root_manifest_entries: topManifest.count,
    source_zip: {
      path: sourceZipPath,
      file_count: sourceEntries.length,
      size_bytes: fs.statSync(sourceZipPath).size,
      sha256: sha256File(sourceZipPath),
    },
    static_demo_zip: {
      path: staticZipPath,
      file_count: staticEntries.length,
      size_bytes: fs.statSync(staticZipPath).size,
      sha256: sha256File(staticZipPath),
    },
  };
  console.log(JSON.stringify(result, null, 2));
}

main();
