// Optional Playwright unpacked-extension smoke harness for environments where
// Playwright and Chromium are preinstalled globally.
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const extPath = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'dist');

async function main() {
  const pw = await import('playwright').catch(() => null);
  if (!pw) {
    process.stderr.write('Playwright package is not installed; skipping Chromium launch.\n');
    return;
  }

  const userDataDir = path.join(extPath, '..', '.pw-user-data');
  const context = await pw.chromium.launchPersistentContext(userDataDir, {
    headless: true,
    args: [`--disable-extensions-except=${extPath}`, `--load-extension=${extPath}`],
  });
  try {
    const pages = context.pages();
    assert.ok(pages.length >= 1, 'Expected Chromium persistent context to open a page');
  } finally {
    await context.close();
  }
}

main().catch((err) => {
  process.stderr.write(`${String(err)}\n`);
  process.exit(1);
});
