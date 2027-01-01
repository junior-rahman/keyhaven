import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const outDir = path.join(repoRoot, 'target', 'release');
mkdirSync(outDir, { recursive: true });

const bundlePath = path.join(outDir, 'keyhaven-mcp.cjs');
const seaConfigPath = path.join(outDir, 'sea-config.json');
const exeName = process.platform === 'win32' ? 'keyhaven-mcp.exe' : 'keyhaven-mcp';
const outputExePath = path.join(outDir, exeName);

const entryPoint = path.join(repoRoot, 'apps', 'mcp-server', 'src', 'index.ts');
const esbuildArgs = [
  '--yes',
  'esbuild',
  entryPoint,
  '--bundle',
  '--platform=node',
  '--format=cjs',
  '--target=node24',
  `--outfile=${bundlePath}`,
];

if (process.platform === 'win32') {
  execFileSync('cmd.exe', ['/d', '/s', '/c', 'npx.cmd', ...esbuildArgs], { cwd: repoRoot, stdio: 'inherit' });
} else {
  execFileSync('npx', esbuildArgs, { cwd: repoRoot, stdio: 'inherit' });
}

writeFileSync(
  seaConfigPath,
  `${JSON.stringify(
    {
      main: bundlePath,
      output: outputExePath,
      disableExperimentalSEAWarning: true,
      useCodeCache: false,
    },
    null,
    2,
  )}\n`,
  'utf8',
);

execFileSync(process.execPath, ['--build-sea', seaConfigPath], { cwd: repoRoot, stdio: 'inherit' });
console.error(`Built ${outputExePath}`);
