import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const distDir = path.join(root, 'dist');
mkdirSync(distDir, { recursive: true });

execFileSync(
  process.execPath,
  [path.join(root, '..', '..', 'node_modules', 'typescript', 'bin', 'tsc'), '-p', path.join(root, 'tsconfig.build.json')],
  { stdio: 'inherit' },
);

// MV3 content_scripts execute as classic scripts (ESM import is disallowed), so inline fill-guard into an IIFE.
const fillGuardJs = readFileSync(path.join(distDir, 'fill-guard.js'), 'utf8')
  .replace(/^import\s+[^;]+;\r?\n/gm, '')
  .replace(/^export\s+/gm, '');
const contentBodyJs = readFileSync(path.join(distDir, 'content.js'), 'utf8')
  .replace(/^import\s+\{[^}]+\}\s+from\s+'\.\/fill-guard\.js';\r?\n/gm, '');
writeFileSync(
  path.join(distDir, 'content.js'),
  `(() => {\n'use strict';\n${fillGuardJs}\n${contentBodyJs}\n})();\n`,
  'utf8',
);

for (const asset of ['manifest.json', 'popup.html', 'popup.css']) {
  copyFileSync(path.join(root, asset), path.join(distDir, asset));
}
