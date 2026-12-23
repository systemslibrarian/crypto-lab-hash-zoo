import AxeBuilder from '@axe-core/playwright';
import { expect, type Page } from '@playwright/test';
import { auditContrast, formatContrastFailures } from './contrast';
import { auditControlNames, formatControlNameFailures } from './control-names';
import { auditNonText, formatNonTextFailures, type NonTextFailure } from './nontext';
import { NONTEXT_BASELINE } from './nontext-baseline';
import { assertThisLab } from './identity';

export const TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'];

/** A phone-width viewport, for the WCAG 1.4.10 reflow half of the gate. */
export const NARROW = { width: 380, height: 800 };

/**
 * Shared machinery for the WCAG gate.
 *
 * Three rules govern everything here:
 *
 *  1. NOTHING IS INJECTED INTO THE PAGE BEFORE A SCAN. The version of this gate
 *     this file replaces force-opened every <details>, added `.is-active` to all
 *     four Info Panel tab panels at once, and stripped inline `display:none` off
 *     every element — a state no visitor can reach, since the tablist shows
 *     exactly one panel at a time. It also froze `animation` and `transition` to
 *     `none`, which makes a suite structurally unable to observe a transition or
 *     theme-swap defect. Every panel is reachable by clicking its tab, and this
 *     gate reaches them that way instead; motion is settled honestly (see
 *     `settle`) rather than frozen.
 *
 *  2. EVERY SCAN ASSERTS ITS CONTENT IS PRESENT FIRST, and there are scans well
 *     past first paint. axe over an empty container passes having checked
 *     nothing. Every exhibit is injected by JS into `#app` (only Further
 *     reading, Related demos and the footer are static), and its
 *     result surfaces — the six-digest comparison table, the avalanche bit
 *     grids, the distribution readout and the length-extension forgery — are all
 *     downstream of a click and render nothing at all until then.
 *
 *  3. `violations` IS NOT THE WHOLE ORACLE. See `scan`.
 */

/**
 * Wait for every running animation and transition to drain.
 *
 * Transitions drain in waves, not in one batch, so a poll for "nothing running
 * right now" can exit through a gap between waves. Require quiescence to hold
 * for several consecutive frames instead.
 *
 * The 20s ceiling is deliberately generous rather than tight: on a loaded
 * machine the raf cadence stretches, and the correct response to that is a
 * longer wait, never a narrower scan.
 */
export async function settle(page: Page): Promise<void> {
  await page.waitForFunction(
    () => {
      const w = window as unknown as { __quietFrames?: number };
      const running = document.getAnimations().filter((a) => a.playState === 'running');
      w.__quietFrames = running.length === 0 ? (w.__quietFrames ?? 0) + 1 : 0;
      return w.__quietFrames >= 6;
    },
    undefined,
    { timeout: 20_000, polling: 'raf' }
  );
}

/**
 * Assert that reduced motion left the page visible, not merely un-animated.
 *
 * The failure mode this guards against is an element whose only route to its
 * visible state is an animation, in a stylesheet whose reduced-motion block
 * cancels that animation without restoring its end state — the element then
 * renders at `opacity: 0` for every reader with the preference set, and a gate
 * that injects `opacity: 1` (as the replaced gate did) paints it back for the
 * scanner alone. The avalanche bit-cells fade in per-cell, which is exactly the
 * shape of thing that can strand at zero.
 */
async function expectNotBlank(page: Page, label: string): Promise<void> {
  const invisible = await page.evaluate(() => {
    const out: string[] = [];
    for (const el of Array.from(document.querySelectorAll('body *'))) {
      const own = Array.from(el.childNodes)
        .filter((n) => n.nodeType === Node.TEXT_NODE)
        .map((n) => n.textContent ?? '')
        .join('')
        .trim();
      if (!own) continue;
      // Deliberately hidden subtrees are not "blank", they are closed.
      if (!(el as HTMLElement).checkVisibility?.({ checkVisibilityCSS: true })) continue;
      let effective = 1;
      let node: Element | null = el;
      while (node) {
        effective *= parseFloat(getComputedStyle(node).opacity);
        node = node.parentElement;
      }
      if (effective === 0) {
        out.push(`${el.tagName.toLowerCase()}.${(el.getAttribute('class') ?? '').trim()}`);
      }
    }
    return Array.from(new Set(out));
  });
  expect(invisible, `no visible text may render at opacity 0 in state: ${label}`).toEqual([]);
}

/**
 * Load the page in a known theme with reduced motion actually in effect, and
 * assert the content every scan relies on is really on the page.
 *
 * `test.use({ reducedMotion })` silently does nothing on Playwright 1.61.1, so
 * the emulation is applied imperatively BEFORE the navigation and then
 * *asserted* from inside the page. Applying it after `goto` is too late — the
 * page reads the media query at module-evaluation time — and without the
 * assertion a gate can believe it is testing a reduced-motion rendering while
 * the page happily animates.
 */
export async function boot(page: Page, theme: 'dark' | 'light'): Promise<void> {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.addInitScript((t) => localStorage.setItem('theme', t), theme);
  /* Not page.goto: a suite that navigates and starts asserting cannot
   * tell this lab's server from anyone else's. See e2e/identity.ts. */
  await assertThisLab(page, '.');
  expect(
    await page.evaluate(() => matchMedia('(prefers-reduced-motion: reduce)').matches),
    'reduced-motion emulation must actually be in effect'
  ).toBe(true);
  await expect(page.locator('html')).toHaveAttribute('data-theme', theme);

  // Every exhibit is injected by JS into `#app`. Assert the structure every
  // scan relies on is really there, so no scan can pass over a shell.
  await expect(page.locator('#app main .panel')).toHaveCount(6);
  await expect(page.locator('#hash-intro h2')).toContainText('What is a hash?');
  await expect(page.locator('#info-panel [role="tab"]')).toHaveCount(4);
  await expect(page.locator('#blockcipher-section .dm-card')).toHaveCount(4);
  await expect(page.locator('#blockcipher-section [data-verdict]')).toHaveCount(0);
  // The intro digest is computed on load from the seeded input, so it is the
  // signal that the lab's hashing path has actually run rather than merely
  // rendered its markup.
  await expect(page.locator('#intro-hash')).not.toBeEmpty();

  await settle(page);
  await expectNotBlank(page, `${theme} first paint`);
}

/**
 * Assert the page does not require horizontal scrolling.
 *
 * WCAG 1.4.10 (Reflow, AA). axe has no rule for this at all, and this lab is a
 * plausible offender: it renders six 64-hex digests side by side, a 256-cell
 * avalanche bit grid, and a monospace padding-block dump in the modal. Each
 * belongs inside its own `overflow-x: auto` container; one missed, or a long
 * digest outside one, pushes the whole document sideways at phone width.
 */
export async function expectNoHorizontalOverflow(page: Page, label: string): Promise<void> {
  const overflow = await page.evaluate(() => {
    const doc = document.documentElement;
    if (doc.scrollWidth <= doc.clientWidth) return null;
    const widest = Array.from(document.querySelectorAll('body *'))
      .map((el) => ({ el, r: el.getBoundingClientRect() }))
      .filter((x) => x.r.width > 0 && x.r.right > doc.clientWidth + 1)
      .sort((a, b) => b.r.right - a.r.right)[0];
    return {
      scrollWidth: doc.scrollWidth,
      clientWidth: doc.clientWidth,
      widest: widest
        ? `${widest.el.tagName.toLowerCase()}${widest.el.id ? '#' + widest.el.id : ''}` +
          `${widest.el.getAttribute('class') ? '.' + widest.el.getAttribute('class')!.trim().split(/\s+/).join('.') : ''}` +
          ` @${Math.round(widest.r.width)}px right=${Math.round(widest.r.right)}`
        : '(none identified)',
    };
  });
  expect(overflow, `page must not scroll horizontally in state: ${label}`).toBeNull();
}

/**
 * Every scrolling container must be operable from the keyboard (WCAG 2.1.1).
 * If it holds no focusable content it needs `tabindex="0"`, so it becomes a
 * focus target arrow keys can then scroll.
 *
 * axe's own `scrollable-region-focusable` covers this, but only where the
 * content actually overflows — the digest table and bit grids only overflow at
 * phone width, so a desktop-only gate never saw them. This assertion runs
 * alongside the axe rule because it names the element and its measurements,
 * which the rule's node target does not.
 */
export async function expectScrollersReachable(page: Page, label: string): Promise<void> {
  const unreachable = await page.evaluate(() => {
    const FOCUSABLE = 'a[href],button,input,select,textarea,[tabindex]:not([tabindex="-1"])';
    return Array.from(document.querySelectorAll<HTMLElement>('body *'))
      .filter((el) => el.scrollWidth > el.clientWidth + 1 || el.scrollHeight > el.clientHeight + 1)
      .filter((el) => {
        const cs = getComputedStyle(el);
        return (
          ['auto', 'scroll'].includes(cs.overflowX) || ['auto', 'scroll'].includes(cs.overflowY)
        );
      })
      .filter((el) => el.tabIndex < 0 && !el.querySelector(FOCUSABLE))
      .map(
        (el) =>
          `${el.tagName.toLowerCase()}.${(el.getAttribute('class') ?? '').trim()}` +
          ` (${el.scrollWidth}x${el.scrollHeight} in ${el.clientWidth}x${el.clientHeight})`
      );
  });
  expect(
    Array.from(new Set(unreachable)),
    `scrolling regions with no keyboard route in state: ${label}`
  ).toEqual([]);
}

/**
 * Scan the page as it currently stands.
 *
 * Five assertions, because axe's `violations` array alone is not a complete
 * oracle:
 *
 *  - `violations` — the usual WCAG A/AA rule failures.
 *  - `incomplete` — axe's "could not decide" bucket, which never reaches the
 *    violations array. The one rule id allowed to remain incomplete is
 *    `color-contrast`, and only because the next assertion computes those
 *    ratios arithmetically. Everything else in that bucket is a real result
 *    axe simply could not finish — including `aria-prohibited-attr`, which is
 *    where an `aria-label` on a role-less div hides, a defect that never
 *    reaches the violations array at all.
 *  - arithmetic contrast — composite-aware WCAG 1.4.3 over every text node,
 *    measured against the surface the text is genuinely painted on.
 *  - keyboard reachability of scrolling regions — WCAG 2.1.1.
 *  - reflow — WCAG 1.4.10, which axe has no rule for at all.
 */
/**
 * WCAG 1.4.11 and generated content, ratcheted against a per-repo baseline.
 *
 * Neither class has ANY other oracle: axe has no rule for non-text contrast,
 * and the arithmetic text walk cannot reach a control's boundary or a
 * `::before` glyph, because a pseudo-element is not an element and owns no text
 * node. Both were being found by hand-sampling screenshot pixels, which does
 * not regress-test.
 *
 * The backlog is real, so this does not block on it — but a check that merely
 * logs is not a gate, and this sweep has spent its whole length deleting checks
 * that could not fail. So it ratchets instead: anything NOT in the baseline
 * fails, anything in the baseline that got WORSE fails, and anything in the
 * baseline that has been FIXED fails until its entry is deleted. That last rule
 * is what stops the allowlist becoming a permanent exemption.
 */
const nonTextSeen = new Set<string>();

export async function expectNoNewNonTextFailures(page: Page, label: string): Promise<void> {
  const found = await auditNonText(page);
  // Capture mode: emit every finding and assert nothing, so a baseline can be
  // generated by the SAME path that checks it. Opt-in via env, and the run is
  // deliberately left failing at the end by `expectBaselineNotStale` so a
  // capture pass can never be mistaken for a passing gate.
  if (process.env.NT_BASELINE_CAPTURE) {
    for (const f of found) {
      console.log(`NTCAP|${f.kind}|${f.selector}|${f.ratio}|${f.required}|${/POSITIONED/.test(f.detail)}`);
    }
    return;
  }
  const problems: string[] = [];
  for (const f of found) {
    const key = `${f.kind}|${f.selector}`;
    nonTextSeen.add(key);
    const base = NONTEXT_BASELINE[key];
    if (!base) {
      problems.push(`NEW ${f.ratio}:1 (needs ${f.required}:1) [${f.kind}] ${f.selector} — ${f.detail}`);
    } else if (f.ratio < base.ratio - 0.01) {
      problems.push(
        `WORSE ${f.selector}: ${f.ratio}:1, baseline recorded ${base.ratio}:1`
      );
    }
  }
  expect(problems, `new or worsened non-text contrast in state: ${label}`).toEqual([]);
}

/**
 * Fail if a baselined finding never appeared during the whole drive.
 *
 * It has either been fixed — in which case delete the entry, which is the point
 * — or the drive stopped reaching the state that shows it, which is a coverage
 * regression worth knowing about. Call once, after `driveAllStates`.
 */
export function expectBaselineNotStale(): void {
  const unseen = Object.keys(NONTEXT_BASELINE).filter((k) => !nonTextSeen.has(k));
  expect(
    unseen,
    'baselined non-text findings that no longer appear — delete them from nontext-baseline.ts (or restore the drive state that showed them)'
  ).toEqual([]);
}

export async function scan(page: Page, label: string): Promise<void> {
  await settle(page);
  await expectNotBlank(page, label);
  const results = await new AxeBuilder({ page }).withTags(TAGS).analyze();

  const violations = results.violations.map((v) => ({
    state: label,
    id: v.id,
    impact: v.impact,
    help: v.help,
    nodes: v.nodes.map((n) => n.target.join(' ')).slice(0, 8),
  }));
  expect(violations, `axe violations in state: ${label}`).toEqual([]);

  const unexplainedIncomplete = results.incomplete
    .filter((v) => v.id !== 'color-contrast')
    .map((v) => ({
      state: label,
      id: v.id,
      nodes: v.nodes.map((n) => n.target.join(' ')).slice(0, 8),
    }));
  expect(unexplainedIncomplete, `axe incomplete results in state: ${label}`).toEqual([]);

  // Deduplicated: a single stylesheet mistake can repeat across many identical
  // cells, and an assertion diff that long is unreadable.
  const contrast = Array.from(new Set(formatContrastFailures(await auditContrast(page))));
  expect(contrast, `measured contrast failures in state: ${label}`).toEqual([]);

  // axe's `label` rule accepts a bare `placeholder` as an accessible name, so a
  // deleted label can leave this gate green. See `control-names.ts`.
  const unnamed = formatControlNameFailures(await auditControlNames(page));
  expect(unnamed, `form controls named only by placeholder/title in state: ${label}`).toEqual([]);

  await expectNoNewNonTextFailures(page, label);
  await expectScrollersReachable(page, label);
  await expectNoHorizontalOverflow(page, label);
}

/**
 * Drive the lab through every state that renders content, scanning each.
 *
 * The replaced gate scanned two states: the untouched page (with all four tab
 * panels forced open at once) and the padding modal. Everything below the fold
 * of a click — the digest comparison, the avalanche grids, the distribution
 * readout, the length-extension forgery — rendered empty at scan time and was
 * therefore never checked.
 */
export async function driveAllStates(page: Page, theme: string): Promise<void> {
  await scan(page, `${theme} / first paint`);

  // Section A — six digests of one message, the widest content on the page.
  await page.locator('#message-input').fill('the quick brown fox');
  await page.locator('#hash-btn').click();
  await expect(page.locator('#hash-results .hex-wrap')).toHaveCount(6);
  await scan(page, `${theme} / digest comparison`);

  await page.locator('aside.hash-note summary').click();
  await scan(page, `${theme} / Keccak suffix explanation`);

  // Section B — avalanche grids, one flipped bit at a time.
  await page.locator('#bit-slider').fill('7');
  await page.locator('#analyze-btn').click();
  await expect(page.locator('#avalanche-grids .bit-cell').first()).toBeVisible();
  await scan(page, `${theme} / avalanche grids`);

  // Section C — the distribution readout.
  await page.locator('#dist-btn').click();
  await expect(page.locator('#dist-result')).not.toBeEmpty();
  await scan(page, `${theme} / distribution`);

  // Section C — the length-extension forgery, the one result that renders a
  // "this succeeded" verdict about a broken construction.
  await page.locator('#lext-secret').fill('sekret');
  await page.locator('#lext-append').fill('&admin=true');
  await page.locator('#lext-btn').click();
  await expect(page.locator('#lext-result')).not.toBeEmpty();
  await scan(page, `${theme} / length extension`);

  // Info Panel — one tab at a time, which is the only way a visitor sees them.
  for (const tab of ['tab-choose', 'tab-md', 'tab-sponge', 'tab-tree']) {
    await page.locator(`#${tab}`).click();
    await expect(page.locator(`#${tab}`)).toHaveAttribute('aria-selected', 'true');
    await scan(page, `${theme} / info panel: ${tab}`);
  }

  // The padding modal, scanned as the whole page rather than in isolation —
  // a modal's contrast depends on the backdrop it is composited over.
  await page.locator('#padding-btn').click();
  await expect(page.locator('#padding-modal')).toBeVisible();
  await scan(page, `${theme} / padding modal`);
  await page.locator('#close-modal').click();
  await driveDMStates(page,theme);
}


export async function driveDMStates(page:Page,label:string):Promise<void>{
  await page.locator('#blockcipher-section').scrollIntoViewIfNeeded();await scan(page,`${label}: DM arrival`);
  await page.locator('#dm-compress').click();await page.locator('#dm-preimage').click();await page.locator('#dm-fixed').click();await page.locator('#dm-hash').click();await scan(page,`${label}: DM default results`);
  await page.locator('#dm-feed').uncheck();await page.locator('#dm-preimage').click();await page.locator('#dm-zero').check();await page.locator('#dm-hash').click();await scan(page,`${label}: DM broken preimage and padding`);
  await page.locator('#dm-hash-result details').first().locator('summary').click();await scan(page,`${label}: DM actual AES trace`);
  await page.locator('#dm-chosen').click();await page.locator('#dm-chosen-result details').last().locator('summary').click();await scan(page,`${label}: DM chosen IV repetitions`);
  await page.locator('#dm-key').fill('abz');await page.locator('#dm-compress').click();await scan(page,`${label}: DM parser error`);
}
