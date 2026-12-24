import { readFileSync } from 'node:fs';
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

const SOLUTION = readFileSync(
  new URL('../python/solutions/inverse_once.py', import.meta.url),
  'utf8',
);
const FIXED = 'def recover(oracle) -> bytes:\n    oracle.info()\n    return bytes(16)\n';
// The control keeps the one inverse call but returns the target instead of its decryption.
const CONTROL = SOLUTION.replace(
  'return oracle.inverse(info["target"])',
  'oracle.inverse(info["target"])\n    return info["target"]',
);

async function runBatch(page: Page, source: string, trials: number): Promise<number> {
  await page.locator('#student-code').fill(source);
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect.poll(
    () => page.locator('#student-state').getAttribute('data-state'),
    { timeout: 180_000 },
  ).toMatch(/^(complete|error)$/);
  const state = await page.locator('#student-state').getAttribute('data-state');
  if (state === 'error') {
    throw new Error(`Challenge run failed: ${await page.locator('#student-state').innerText()}`);
  }
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', {
    timeout: 180_000,
  });
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

async function runForError(page: Page, source: string): Promise<void> {
  const previousId = await page.locator('#student-state').getAttribute('data-run-id');
  await page.locator('#student-code').fill(source);
  await page.locator('#student-run').click();
  if (previousId) {
    await expect(page.locator('#student-state')).not.toHaveAttribute('data-run-id', previousId, {
      timeout: 180_000,
    });
  }
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', {
    timeout: 180_000,
  });
}

test.describe('Python Hash Zoo free-start preimage Challenge', () => {
  test.describe.configure({ mode: 'serial', timeout: 180_000 });

  test('uses the shared panel, exact callout, strict order and lazy runtime', async ({ page }) => {
    const pyodideRequests: string[] = [];
    page.on('request', (request) => {
      if (request.url().includes('/pyodide/')) pyodideRequests.push(request.url());
    });
    await page.goto('.');
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText(
      '🎯 Challenge — write your own attack in Python and measure it →',
    );
    await expect(page.locator('main #challenge')).toHaveCount(0);
    await expect(page.locator('#further-reading')).toBeVisible();
    await expect(page.locator('main #further-reading')).toHaveCount(0);
    await expect(page.locator('#further-reading h2')).toHaveText('Further reading');
    await expect(page.locator('#further-reading li')).toHaveCount(9);
    await page.locator('.challenge-callout a').click();
    await expect(page.locator('#challenge h2').first()).toHaveText('Challenge');
    await expect(page.locator('.challenge-kind')).toHaveText('Recover');
    await expect(page.locator('.challenge-level')).toHaveText('Beginner');
    await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.10.1');
    await expect(page.locator('#challenge')).toHaveAttribute('data-pyodide-version', '314.0.8');
    await expect(page.locator('#student-code')).toHaveValue(/^def recover\(oracle\) -> bytes:/);
    await expect(page.locator('#student-python-kit a')).toHaveAttribute(
      'href',
      'hash-zoo-python-kit.zip',
    );
    await expect(page.locator('#student-output')).toHaveAttribute('aria-label', 'Printed text of the last game');
    await expect(page.locator('#student-output')).not.toHaveAttribute('aria-labelledby', /./);
    expect(await page.locator('[data-challenge-part]').evaluateAll((nodes) =>
      nodes.map((node) => (node as HTMLElement).dataset.challengePart),
    )).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit']);
    expect(pyodideRequests).toEqual([]);
  });

  for (const legacy of ['student-adversary', 'attack-challenge']) {
    test(`redirects the legacy #${legacy} link to the Challenge`, async ({ page }) => {
      await page.goto(`./#${legacy}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator('#challenge')).toBeInViewport();
    });
  }

  test('recovers every fresh preimage and rejects a fixed-block control', async ({ page }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.goto('./#challenge');
    expect(await runBatch(page, SOLUTION, 10)).toBe(10);
    const firstId = await page.locator('#student-state').getAttribute('data-run-id');
    await expect(page.locator('#student-stat-explanation')).toContainText('2^-128');

    expect(await runBatch(page, FIXED, 10)).toBe(0);
    expect(await page.locator('#student-state').getAttribute('data-run-id')).not.toBe(firstId);

    expect(CONTROL).not.toBe(SOLUTION);
    expect(await runBatch(page, CONTROL, 10)).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('Your 16 bytes are not the hidden input x.');
  });

  test('names a wrong argument and an exceeded limit, even when the program catches the error', async ({ page }) => {
    await page.goto('./#challenge');
    const head = 'def recover(oracle) -> bytes:\n    info = oracle.info()\n';
    await runForError(page, `${head}    try:\n        oracle.inverse(bytes(15))\n    except Exception:\n        pass\n    return oracle.inverse(info["target"])\n`);
    await expect(page.locator('#student-state')).toContainText(
      'Wrong length: oracle.inverse(block) must be exactly 16 bytes (1 block), but you sent 15.',
    );
    await runForError(page, `${head}    x = oracle.inverse(info["target"])\n    try:\n        oracle.inverse(info["target"])\n    except Exception:\n        pass\n    return x\n`);
    await expect(page.locator('#student-state')).toContainText(
      'Over budget: this game allows 1 oracle call, and your program made call number 2 (oracle.inverse).',
    );
    await runForError(page, 'def recover(oracle) -> bytes:\n    oracle.info("please")\n    return bytes(16)\n');
    await expect(page.locator('#student-state')).toContainText('Call oracle.info() with no argument.');
    await runForError(page, `${head}    try:\n        oracle.info()\n    except Exception:\n        pass\n    return oracle.inverse(info["target"])\n`);
    await expect(page.locator('#student-state')).toContainText('at most 1 calls to its public helper oracles');
    await expect(page.locator('#student-completed')).toHaveText('0');
  });

  test('preserves a fresh result on no-op events, retires edits and reruns freshly', async ({ page }) => {
    await page.goto('./#challenge');
    expect(await runBatch(page, SOLUTION, 10)).toBe(10);
    const first = await page.locator('#student-state').getAttribute('data-run-id');
    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete');
    await expect(page.locator('#student-state')).toHaveAttribute('data-run-id', first!);

    await page.locator('#student-code').fill(`${SOLUTION}\n# actual edit\n`);
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'retired');
    await expect(page.locator('#student-state')).toContainText('Run again');

    await page.locator('#student-run').click();
    const second = await page.locator('#student-state').getAttribute('data-run-id');
    expect(second).not.toBe(first);
    await page.locator('#student-run').dispatchEvent('click');
    await expect(page.locator('#student-state')).toHaveAttribute('data-run-id', second!);
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
  });

  test('names student exceptions, wrong types and timeouts, then recovers cleanly', async ({ page }) => {
    await page.goto('./#challenge');
    await runForError(page, 'def recover(oracle) -> bytes:\n    raise RuntimeError("student marker")\n');
    await expect(page.locator('#student-state')).toContainText('student marker');

    await runForError(page, 'def recover(oracle) -> bytes:\n    return "not bytes"\n');
    await expect(page.locator('#student-state')).toContainText('must be a byte array');

    await runForError(page, 'def recover(oracle) -> bytes:\n    while True:\n        pass\n');
    await expect(page.locator('#student-state')).toContainText(/time limit|timed out/i);
    expect(await runBatch(page, SOLUTION, 10)).toBe(10);
  });

  test('fails closed when the runtime cannot load and still offers the kit', async ({ page }) => {
    await page.route('**/pyodide/**', (route) => route.abort());
    await page.goto('./#challenge');
    await page.locator('#student-code').fill(FIXED);
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 120_000 });
    await expect(page.locator('#student-state')).toContainText(/load|runtime|Python/i);
    await expect(page.locator('#student-python-kit a')).toBeVisible();
  });

  test('refuses oversized share code and never executes imported fragments', async ({ page, context }) => {
    await page.goto('./#challenge');
    await page.locator('#student-code').fill(`# ${'x'.repeat(9000)}\n${FIXED}`);
    await page.locator('#student-share').click();
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
    await expect(page.locator('#student-share-link')).toBeHidden();

    const second = await context.newPage();
    const requested: string[] = [];
    second.on('request', (request) => requested.push(request.url()));
    await second.goto(`${page.url().split('#')[0]}#share=not-really-base64!!`);
    await expect(second.locator('#student-share-status')).toContainText('damaged');
    await expect(second.locator('#student-completed')).toHaveText('0');
    expect(requested.some((request) => request.includes('/pyodide/'))).toBe(false);
  });

  for (const viewport of [
    { name: 'desktop', width: 1280, height: 900 },
    { name: '380px', width: 380, height: 900 },
    { name: '320px', width: 320, height: 900 },
  ]) {
    test(`has no Challenge or reading axe/reflow failures at ${viewport.name}`, async ({ page }) => {
      await page.setViewportSize({ width: viewport.width, height: viewport.height });
      await page.goto('./#challenge');
      expect(await runBatch(page, SOLUTION, 10)).toBe(10);
      const results = await new AxeBuilder({ page })
        .include('#challenge')
        .include('#further-reading')
        .analyze();
      expect(results.violations).toEqual([]);
      const overflow = await page.locator('#challenge, #further-reading').evaluateAll((nodes) =>
        nodes.filter((node) => node.scrollWidth > node.clientWidth + 1).map((node) => node.id),
      );
      expect(overflow).toEqual([]);
    });
  }
});
