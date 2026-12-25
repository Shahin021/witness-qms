import { build } from 'esbuild';
import { cpSync, copyFileSync, mkdirSync, rmSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const siteDir = path.join(ROOT, 'site');

// Remove stale files only inside disposable build output site/
rmSync(siteDir, { recursive: true, force: true });
mkdirSync(path.join(siteDir, 'console', 'dist'), { recursive: true });
cpSync(path.join(ROOT, 'home', 'marks'), path.join(siteDir, 'marks'), { recursive: true });
copyFileSync(path.join(ROOT, 'home', 'index.html'), path.join(siteDir, 'index.html'));
for (const f of ['index.html', 'styles.css', 'dist/witness.js']) {
  copyFileSync(path.join(ROOT, 'web', f), path.join(siteDir, 'console', f));
}
await build({
  entryPoints: [path.join(ROOT, 'home', 'seal-source.js')],
  bundle: true,
  platform: 'browser',
  minify: true,
  outfile: path.join(siteDir, 'seal.js'),
});
console.log('Built site/ (home + console + marks + seal.js)');
