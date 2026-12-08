import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync } from 'node:fs';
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

for (const asset of ['manifest.json', 'popup.html', 'popup.css']) {
  copyFileSync(path.join(root, asset), path.join(distDir, asset));
}
