#!/usr/bin/env node
/**
 * Generates a deterministic CycloneDX 1.5 JSON SBOM combining Cargo (`cargo metadata --locked`)
 * and pnpm production (`pnpm -r list --json --depth Infinity --prod`) dependencies.
 */
import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';

function parseArgs(argv) {
  let outPath = null;
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--out') {
      const next = argv[i + 1];
      if (!next) throw new Error('--out requires a file path');
      outPath = resolve(next);
      i += 1;
    }
  }
  return { outPath };
}

function runJsonCommand(cmd, args, cwd, extraOpts = {}) {
  const stdout = execFileSync(cmd, args, {
    cwd,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
    ...extraOpts,
  });
  return JSON.parse(stdout);
}

function collectCargoComponents(repoRoot) {
  const meta = runJsonCommand('cargo', ['metadata', '--format-version', '1', '--locked'], repoRoot);
  const byRef = new Map();
  for (const pkg of meta.packages ?? []) {
    if (!pkg.name || !pkg.version) continue;
    const isWorkspaceMember = (meta.workspace_members ?? []).includes(pkg.id);
    const purl = `pkg:cargo/${pkg.name}@${pkg.version}`;
    if (byRef.has(purl)) continue;
    byRef.set(purl, {
      type: isWorkspaceMember ? 'application' : 'library',
      'bom-ref': purl,
      name: pkg.name,
      version: pkg.version,
      purl,
      ...(pkg.license ? { licenses: [{ license: { id: String(pkg.license) } }] } : {}),
    });
  }
  return [...byRef.values()];
}

function collectPnpmComponents(repoRoot) {
  const projects =
    process.platform === 'win32'
      ? runJsonCommand('cmd.exe', ['/d', '/s', '/c', 'pnpm.cmd', '-r', 'list', '--json', '--depth', 'Infinity', '--prod'], repoRoot)
      : runJsonCommand('pnpm', ['-r', 'list', '--json', '--depth', 'Infinity', '--prod'], repoRoot);
  const byRef = new Map();

  const walkNodeMap = (deps) => {
    if (!deps || typeof deps !== 'object') return;
    for (const [depName, info] of Object.entries(deps)) {
      if (!info || typeof info !== 'object') continue;
      const version = typeof info.version === 'string' ? info.version : '';
      if (version && !version.startsWith('link:') && !version.startsWith('workspace:')) {
        const purl = `pkg:npm/${depName.replace(/^@/, '%40')}@${version}`;
        if (!byRef.has(purl)) {
          byRef.set(purl, {
            type: 'library',
            'bom-ref': purl,
            name: depName,
            version,
            purl,
          });
        }
      }
      walkNodeMap(info.dependencies);
      walkNodeMap(info.optionalDependencies);
    }
  };

  for (const proj of Array.isArray(projects) ? projects : [projects]) {
    if (proj?.name && proj?.version) {
      const purl = `pkg:npm/${String(proj.name).replace(/^@/, '%40')}@${proj.version}`;
      if (!byRef.has(purl)) {
        byRef.set(purl, {
          type: 'application',
          'bom-ref': purl,
          name: proj.name,
          version: proj.version,
          purl,
        });
      }
    }
    walkNodeMap(proj?.dependencies);
    walkNodeMap(proj?.optionalDependencies);
  }

  return [...byRef.values()];
}

function main() {
  const { outPath } = parseArgs(process.argv.slice(2));
  const repoRoot = resolve(import.meta.dirname, '..');
  const rootPkg = JSON.parse(readFileSync(resolve(repoRoot, 'package.json'), 'utf8'));

  const components = [...collectCargoComponents(repoRoot), ...collectPnpmComponents(repoRoot)].sort((a, b) =>
    a.purl.localeCompare(b.purl),
  );

  const bom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:00000000-0000-4000-8000-${String(components.length).padStart(12, '0')}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      component: {
        type: 'application',
        name: String(rootPkg.name ?? 'keyhaven'),
        version: '0.1.0',
      },
    },
    components,
  };

  const json = `${JSON.stringify(bom, null, 2)}\n`;
  if (outPath) {
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, json, 'utf8');
    console.error(`Wrote CycloneDX 1.5 SBOM with ${components.length} components to ${outPath}`);
  } else {
    process.stdout.write(json);
  }
}

main();
