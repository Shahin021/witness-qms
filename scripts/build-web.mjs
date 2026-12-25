import { build } from 'esbuild';
import fs from 'node:fs';
import path from 'node:path';

const distDir = path.resolve('web/dist');
fs.mkdirSync(distDir, { recursive: true });

await build({
  entryPoints: ['web/src/app.js'],
  bundle: true,
  format: 'esm',
  platform: 'browser',
  target: ['es2022'],
  minify: true,
  outfile: path.join(distDir, 'witness.js'),
  loader: { '.json': 'json' },
});

const stat = fs.statSync(path.join(distDir, 'witness.js'));
console.log(`Built web/dist/witness.js (${(stat.size / 1024).toFixed(1)} KiB)`);
