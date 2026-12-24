import { mountBlockCipherSection } from './blockcipher/panel';
import { mountExhibitStrip } from './exhibit-strip';
import { mountHashZooChallenge } from './student-challenge';
import { describeBitFlip, inputBitStrip, maxBitPosition } from './avalanche';
import {
  avalancheAnalysis,
  avalancheDistribution,
  DIST_MAX_BITS,
  hashAll,
  lengthExtend,
  oneLineHash,
  paddingInfo,
  type AvalancheDistribution,
  type AvalanchePerAlgorithm,
  type HashResults,
  type HashAlgorithm,
  type LengthExtensionResult,
} from './hasher';

const defaultMessage = 'The quick brown fox jumps over the lazy dog';

/**
 * Placeholders for the two panels that are NOT recomputed as you type.
 *
 * Everything else in the lab re-renders on every keystroke, so these two were
 * the only places a previous run's result could survive its own inputs — and
 * both did. Editing the message left the sweep panel asserting "344 single-bit
 * flips ... every one of the message's 344 input bits" about a message that no
 * longer existed (clearing the message entirely put "Add a message above" in
 * the strip and the grids while the histogram still reported its statistics),
 * and editing the secret left the forgery panel publishing SHA-256 of the OLD
 * secret under "all you legitimately hold", with the wrong byte length beside
 * it. The sweep stays click-driven because it is heavy; the fix is to retire
 * the stale answer rather than to recompute it.
 */
const SWEEP_PLACEHOLDER =
  '<p class="empty-state">Press <strong>Run every-bit sweep</strong> to flip every input bit and plot the distribution.</p>';
const FORGERY_STALE =
  '<p class="empty-state">Inputs changed. Press <strong>Forge extended hash</strong> to run the attack against the secret and appended bytes now in the fields above.</p>';

// Uniform, non-decorative byte spans. The previous byte-N (index mod 8)
// coloring looked meaningful but wasn't, inviting learners to hunt for a
// pattern that didn't exist; per-byte color now only appears in the avalanche
// heatmap where it actually encodes how many bits changed.
function renderByteSpans(hex: string): string {
  const chunks = hex.match(/.{1,2}/g) ?? [];
  return chunks.map((chunk) => `<span class="byte">${chunk}</span>`).join('');
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function formatMicros(ms: number): string {
  return `${(ms * 1000).toFixed(2)} µs`;
}

function makeHashRows(results: HashResults): string {
  return `
    <tr>
      <th scope="row">Output (hex)</th>
      <td data-label="SHA-256">
        <div class="hex-wrap">${renderByteSpans(results.sha256.hex)}</div>
        <button class="copy-btn" type="button" data-copy="${results.sha256.hex}" aria-label="Copy SHA-256 hash">Copy</button>
      </td>
      <td data-label="SHA3-256">
        <div class="hex-wrap">${renderByteSpans(results.sha3.hex)}</div>
        <button class="copy-btn" type="button" data-copy="${results.sha3.hex}" aria-label="Copy SHA3-256 hash">Copy</button>
      </td>
      <td data-label="Keccak-256">
        <div class="hex-wrap">${renderByteSpans(results.keccak.hex)}</div>
        <button class="copy-btn" type="button" data-copy="${results.keccak.hex}" aria-label="Copy Keccak-256 hash">Copy</button>
      </td>
      <td data-label="BLAKE3">
        <div class="hex-wrap">${renderByteSpans(results.blake3.hex)}</div>
        <button class="copy-btn" type="button" data-copy="${results.blake3.hex}" aria-label="Copy BLAKE3 hash">Copy</button>
      </td>
      <td data-label="MD5">
        <span class="legacy-badge">Legacy · collision-broken</span>
        <div class="hex-wrap">${renderByteSpans(results.md5.hex)}</div>
        <button class="copy-btn" type="button" data-copy="${results.md5.hex}" aria-label="Copy MD5 hash">Copy</button>
      </td>
      <td data-label="SHA-1">
        <span class="legacy-badge">Legacy · collision-broken</span>
        <div class="hex-wrap">${renderByteSpans(results.sha1.hex)}</div>
        <button class="copy-btn" type="button" data-copy="${results.sha1.hex}" aria-label="Copy SHA-1 hash">Copy</button>
      </td>
    </tr>
    <tr>
      <th scope="row">Output size</th>
      <td data-label="SHA-256">256 bits</td>
      <td data-label="SHA3-256">256 bits</td>
      <td data-label="Keccak-256">256 bits</td>
      <td data-label="BLAKE3">256 bits</td>
      <td data-label="MD5">128 bits</td>
      <td data-label="SHA-1">160 bits</td>
    </tr>
    <tr>
      <th scope="row">Internal state <span class="th-note">(running memory between blocks)</span></th>
      <td data-label="SHA-256">256-bit chaining value <span class="td-note">(all of it is published as the digest)</span></td>
      <td data-label="SHA3-256">1600-bit state, split 1088 rate | 512 capacity <span class="td-note">(the 512 stays hidden)</span></td>
      <td data-label="Keccak-256">1600-bit state, split 1088 rate | 512 capacity <span class="td-note">(same split as SHA3-256)</span></td>
      <td data-label="BLAKE3">256-bit chaining value per tree node</td>
      <td data-label="MD5">128-bit chaining value</td>
      <td data-label="SHA-1">160-bit chaining value</td>
    </tr>
    <tr>
      <th scope="row">Construction <span class="th-note">(how blocks are combined)</span></th>
      <td data-label="SHA-256">Merkle-Damgard <span class="td-note">(one block after another)</span></td>
      <td data-label="SHA3-256">Sponge <span class="td-note">(absorb then squeeze)</span></td>
      <td data-label="Keccak-256">Sponge <span class="td-note">(different suffix from SHA3-256)</span></td>
      <td data-label="BLAKE3">Binary tree <span class="td-note">(leaves combined in parallel)</span></td>
      <td data-label="MD5">Merkle-Damgard <span class="td-note">(512-bit blocks)</span></td>
      <td data-label="SHA-1">Merkle-Damgard <span class="td-note">(512-bit blocks)</span></td>
    </tr>
  `;
}

function makeTimingHtml(results: HashResults): string {
  return `
    <div class="timing-grid">
      <div class="timing-cell"><span class="timing-algo">SHA-256</span><span class="timing-num">${formatMicros(results.sha256.timeMs)}</span></div>
      <div class="timing-cell"><span class="timing-algo">SHA3-256</span><span class="timing-num">${formatMicros(results.sha3.timeMs)}</span></div>
      <div class="timing-cell"><span class="timing-algo">Keccak-256</span><span class="timing-num">${formatMicros(results.keccak.timeMs)}</span></div>
      <div class="timing-cell"><span class="timing-algo">BLAKE3</span><span class="timing-num">${formatMicros(results.blake3.timeMs)}</span></div>
      <div class="timing-cell"><span class="timing-algo">MD5 (legacy)</span><span class="timing-num">${formatMicros(results.md5.timeMs)}</span></div>
      <div class="timing-cell"><span class="timing-algo">SHA-1 (legacy)</span><span class="timing-num">${formatMicros(results.sha1.timeMs)}</span></div>
    </div>
  `;
}

// Heatmap: for each output byte, count how many of its 8 bits
// changed (0..8) so the color carries information (uniform diffusion) instead
// of the old decorative index-mod-8 tint.
function perByteChanges(changedBitMap: boolean[]): number[] {
  const counts: number[] = [];
  for (let byteIndex = 0; byteIndex < changedBitMap.length / 8; byteIndex += 1) {
    let n = 0;
    for (let bit = 0; bit < 8; bit += 1) {
      if (changedBitMap[byteIndex * 8 + bit]) n += 1;
    }
    counts.push(n);
  }
  return counts;
}

function renderGrid(data: AvalanchePerAlgorithm, id: string): string {
  const outputBits = data.changedBitMap.length;
  const legacy = id === 'md5' || id === 'sha-1';
  const pct = data.diffPercent;
  const delta = Math.abs(pct - 50);
  const quality = delta <= 6 ? 'ideal' : delta <= 12 ? 'good' : 'off';
  const heat = perByteChanges(data.changedBitMap);
  return `
    <div class="algo-card">
      <h3>${id.toUpperCase()}</h3>
      ${legacy ? '<p class="legacy-badge">Legacy · collision-broken</p>' : ''}
      <p class="algo-meta">Changed: <strong>${data.diffBits}/${outputBits}</strong> bits (${pct.toFixed(1)}%)</p>
      <div class="meter is-${quality}" aria-hidden="true">
        <div class="meter-fill" style="width:${pct.toFixed(1)}%"></div>
        <span class="meter-mark"></span>
      </div>
      <div class="bit-grid" role="img" aria-label="${id}: ${data.diffBits} of ${outputBits} output bits changed, ${pct.toFixed(1)} percent, ${delta <= 6 ? 'close to the ideal 50 percent' : 'away from the ideal 50 percent'}">
        ${data.changedBitMap
          .map(
            (changed, index) =>
              `<div class="bit-cell ${changed ? 'changed' : 'same'}" style="transition-delay:${index * 2}ms" title="Bit ${index + 1}: ${changed ? 'changed' : 'same'}"></div>`,
          )
          .join('')}
      </div>
      <p class="heatmap-caption">Per-byte heatmap — how many of each output byte's 8 bits changed. Even, near-4/8 shading everywhere is the goal (uniform diffusion).</p>
      <div class="byte-heatmap" role="img" aria-label="${id}: per-byte change heatmap. Each of ${heat.length} output bytes changed between ${Math.min(...heat)} and ${Math.max(...heat)} of its 8 bits.">
        ${heat
          .map(
            (n, index) =>
              `<div class="heat-cell heat-${n}" title="Byte ${index + 1}: ${n}/8 bits changed"></div>`,
          )
          .join('')}
      </div>
    </div>
  `;
}

function buildAppHtml(): string {
  return `
    <a href="#hash-comparison" class="skip-link">Skip to main content</a>

    <main>
    <header class="cl-hero">
      <div class="cl-hero-main">
        <h1 class="cl-hero-title">Hash Zoo</h1>
        <p class="cl-hero-sub">SHA-256 · SHA3-256 · Keccak-256 · BLAKE3 · MD5 / SHA-1 (legacy)</p>
        <p class="cl-hero-desc">Hashes the same message through Merkle-Damgard, sponge, and tree constructions side-by-side, then flips a single input bit so you can watch each design's avalanche scatter across the output.</p>
      </div>
      <aside class="cl-hero-why" aria-label="Why it matters">
        <span class="cl-hero-why-label">WHY IT MATTERS</span>
        <p class="cl-hero-why-text">Hashes support file checks, signatures, and blockchains. Watch a one-bit input change spread across a digest, then try a length-extension attack. Avalanche illustrates diffusion; it does not prove collision resistance or authenticate a message.</p>
      </aside>
    </header>

    <aside class="challenge-callout" aria-label="Challenge entry">
      <a href="#challenge">🎯 Challenge — write your own attack in Python and measure it →</a>
    </aside>

    <nav class="exhibit-strip" aria-label="Exhibits">
      <ol role="list">
        <li><a class="exhibit-strip-item" href="#hash-intro"><span class="exhibit-strip-num" aria-hidden="true">01</span> What is a hash?</a></li>
        <li><a class="exhibit-strip-item" href="#hash-comparison"><span class="exhibit-strip-num" aria-hidden="true">02</span> Hash Comparison</a></li>
        <li><a class="exhibit-strip-item" href="#avalanche-section"><span class="exhibit-strip-num" aria-hidden="true">03</span> Avalanche Effect</a></li>
        <li><a class="exhibit-strip-item" href="#construction-section"><span class="exhibit-strip-num" aria-hidden="true">04</span> Construction Comparison</a></li>
        <li><a class="exhibit-strip-item" href="#blockcipher-section"><span class="exhibit-strip-num" aria-hidden="true">05</span> A hash from a block cipher</a></li>
        <li><a class="exhibit-strip-item" href="#info-panel"><span class="exhibit-strip-num" aria-hidden="true">06</span> Info Panel</a></li>
        <li><a class="exhibit-strip-item" href="#challenge"><span class="exhibit-strip-num" aria-hidden="true">07</span> Challenge</a></li>
      </ol>
    </nav>

    <section class="panel" id="hash-intro">
      <h2>Start here - What is a hash?</h2>
      <p class="intro-lead">A <strong>hash function</strong> takes any input and boils it down to a short, fixed-size fingerprint. These properties matter when you use a cryptographic hash:</p>
      <ul class="intro-rules">
        <li><strong>Deterministic</strong> — the same input always gives the same fingerprint.</li>
        <li><strong>Fixed-size</strong> — the comparison uses a fixed digest length for each algorithm. SHA-256 returns 256 bits for a tweet or a movie.</li>
        <li><strong>Preimage resistance</strong> — given a digest, finding an input that produces it should be computationally infeasible. A short list of possible messages can still be checked by hashing each one.</li>
        <li><strong>Collision resistance</strong> — finding any two distinct inputs with the same digest should be infeasible. This is a different task from matching a digest chosen in advance.</li>
      </ul>
      <p>A hash does not encrypt a message or identify its sender. Anyone can recompute an unkeyed digest after changing a file, so an integrity check needs a trusted expected digest, a MAC such as HMAC, or a verified signature. SHA-256, SHA-384 and SHA-512 belong to SHA-2; their numbers name digest lengths. Sources: <a href="https://csrc.nist.gov/pubs/fips/180-4/upd1/final">FIPS 180-4</a> and <a href="https://www.rfc-editor.org/rfc/rfc2104.html">RFC 2104 §1</a>.</p>
      <div class="intro-live">
        <label for="intro-input">Try it — type anything:</label>
        <input id="intro-input" type="text" value="hello" autocomplete="off" spellcheck="false" />
        <p class="intro-output" aria-live="polite">
          <span class="intro-arrow" aria-hidden="true">SHA-256 →</span>
          <code id="intro-hash"></code>
        </p>
        <p class="intro-hint">Edit one letter and compare the fingerprints. Section B measures the <em>avalanche effect</em> by changing one input bit and counting how many output bits change. About half is an expectation over many changes. This page then compares three different ways of building that fingerprint.</p>
      </div>
    </section>

    <section class="panel" id="hash-comparison">
      <h2>Section A - Hash Comparison</h2>
      <p class="section-lead">Six hash functions, three construction families. Each column computes a real digest of the same message in your browser: 256 bits for the first four, 128 for MD5, and 160 for SHA-1. The two legacy hashes have broken collision resistance. SHA3-256 and Keccak-256 share the same sponge design, but use different input suffixes. Compare their outputs below; Sections C and the info panel explain the constructions.</p>
      <label for="message-input">Message</label>
      <textarea id="message-input" rows="4">${defaultMessage}</textarea>
      <div class="button-row">
        <button id="hash-btn" type="button">Hash All Six</button>
        <button id="padding-btn" class="ghost-btn" type="button">Padding info</button>
      </div>
      <div class="table-wrap" tabindex="0" role="region" aria-label="Hash comparison results">
        <table aria-label="Hash comparison results">
          <caption class="sr-only">Side-by-side comparison of SHA-256, SHA3-256, Keccak-256, BLAKE3, and legacy MD5 and SHA-1</caption>
          <thead>
            <tr>
              <td></td>
              <th scope="col">SHA-256</th>
              <th scope="col">SHA3-256</th>
              <th scope="col">Keccak-256</th>
              <th scope="col">BLAKE3</th>
              <th scope="col">MD5 <span class="legacy-badge">Legacy</span></th>
              <th scope="col">SHA-1 <span class="legacy-badge">Legacy</span></th>
            </tr>
          </thead>
          <tbody id="hash-results"></tbody>
        </table>
      </div>
      <p class="consistency">Same input -> same output.</p>
      <aside class="hash-note" aria-labelledby="keccak-heading">
        <h3 id="keccak-heading">Keccak-256 and SHA3-256: same engine, different fingerprints</h3>
        <p>Both use Keccak-f[1600], a 1088-bit rate, a 512-bit capacity, and a 256-bit output. SHA3-256 adds a domain-separation suffix before padding; original Keccak-256 does not use that SHA-3 suffix. That small input change gives different digests for the same message. They are distinct functions, not interchangeable names.</p>
        <p><strong>Try it:</strong> enter <code>abc</code> above, then clear the message. Compare the two columns each time. Ethereum uses original Keccak-256; a protocol asking for it will not accept a SHA3-256 digest in its place.</p>
        <details class="advanced">
          <summary>See the suffix bytes and sources</summary>
          <p>For byte-aligned messages, the combined suffix and first padding bits are encoded as <code>0x01</code> for Keccak-256 and <code>0x06</code> for SHA3-256. These are padding encodings, not bytes to append manually to the text field.</p>
          <p>Sources: <a href="https://keccak.team/keccak_specs_summary.html" target="_blank" rel="noreferrer">Keccak Team specification summary</a> and <a href="https://ethereum.org/en/developers/docs/data-structures-and-encoding/patricia-merkle-trie/" target="_blank" rel="noreferrer">Ethereum's Keccak-256 usage</a>.</p>
        </details>
      </aside>
      <p class="hash-note legacy-hashes"><strong>MD5 and SHA-1: historical comparison only.</strong> Both have broken collision resistance. A convincing avalanche pattern does not make them safe for signatures or adversarial integrity checks. <a href="https://systemslibrarian.github.io/crypto-lab-collision-vault/">See a real collision in Collision Vault</a>: different files with the same digest.</p>
      <details class="timing-details">
        <summary>Show indicative timing (not a benchmark)</summary>
        <div id="timing-grid-host"></div>
        <p class="timing-note">In-browser average over 100 iterations, in microseconds. Indicative only: JIT warmup, garbage collection, CPU throttling, and other tabs make small measurements noisy. This loop uses portable single-threaded JavaScript. It cannot demonstrate BLAKE3's native parallel speed advantage from SIMD and multiple threads. For a real comparison, measure native builds on large inputs; do not infer a universal speed ranking from this table.</p>
      </details>
    </section>

    <section class="panel" id="avalanche-section">
      <h2>Section B - Avalanche Effect</h2>
      <p class="section-lead">The headline property: flip <strong>one</strong> input bit and about <strong>half</strong> of each digest's output bits flip (128 for MD5, 160 for SHA-1, 256 for the others) — unpredictably. Watch the cause (one input bit, left) and the effect (the output storm, right) in the same view.</p>
      <p id="message-preview"></p>
      <div class="slider-row">
        <label for="bit-slider">Bit position to flip</label>
        <output id="bit-value" for="bit-slider" class="slider-value">0</output>
      </div>
      <input id="bit-slider" type="range" min="0" value="0" step="1" aria-describedby="bit-label" />
      <p id="bit-label"></p>

      <div class="cause-effect">
        <div class="cause-panel">
          <h3 class="mini-head">Cause: input bits</h3>
          <p class="mini-note"><span id="input-bit-caption"></span></p>
          <div id="input-strip" class="input-strip" role="img" tabindex="0" aria-label="Input bit strip"></div>
        </div>
      </div>

      <button id="analyze-btn" type="button">Analyze Avalanche</button>
      <ul class="legend" aria-label="Avalanche grid legend">
        <li><span class="legend-swatch swatch-changed" aria-hidden="true"></span> Changed bit (striped)</li>
        <li><span class="legend-swatch swatch-same" aria-hidden="true"></span> Unchanged bit (solid)</li>
        <li><span class="legend-swatch swatch-ideal" aria-hidden="true"></span> Meter mark = ideal 50%</li>
      </ul>
      <p class="mini-head effect-head">Effect: output bits (~50% flip)</p>
      <div id="avalanche-grids" class="avalanche-wrap">
        <p class="empty-state">Scroll here or press <strong>Analyze Avalanche</strong> to compute the bit-change grids.</p>
      </div>
      <p class="ideal-note">Each card's meter shows how close the change lands to 50% of that algorithm's output bits. This measures diffusion, not security: MD5 and SHA-1 can show a strong avalanche effect despite their broken collision resistance.</p>

      <div class="dist-block">
        <h3 class="mini-head">Is ~50% just luck? Flip every bit and see.</h3>
        <p class="mini-note">One flip landing near 50% could be coincidence. This flips <em>every</em> input bit in turn and plots the distribution of output-diff percentages. Clustering around 50% demonstrates diffusion across many flips; it does not prove collision resistance. Shorter digests naturally show more variation in their percentages. Past ${DIST_MAX_BITS} bits (messages over ${DIST_MAX_BITS / 8} bytes) it samples evenly instead of flipping every bit, so the sweep stays responsive; the readout always says which of the two it did.</p>
        <div class="dist-controls">
          <label for="dist-algo">Algorithm</label>
          <select id="dist-algo">
            <option value="sha256">SHA-256</option>
            <option value="sha3">SHA3-256</option>
            <option value="keccak">Keccak-256</option>
            <option value="blake3">BLAKE3</option>
            <option value="md5">MD5 (legacy · collision-broken)</option>
            <option value="sha1">SHA-1 (legacy · collision-broken)</option>
          </select>
          <button id="dist-btn" type="button">Run every-bit sweep</button>
        </div>
        <div id="dist-result" class="dist-result"></div>
      </div>
    </section>

    <section class="panel" id="construction-section">
      <h2>Section C - Construction Comparison</h2>
      <p class="section-lead">Six hashes, three construction families: SHA3-256 and Keccak-256 share the sponge; MD5 and SHA-1 use the same broad Merkle-Damgard structure as SHA-256, with different compression functions and output sizes. The single most consequential difference: what the final digest reveals about the hash's <em>internal state</em>. Merkle-Damgard publishes its whole state as the digest — so an attacker can resume from it. The sponge withholds an internal <span class="term">capacity <span class="term-def">(the part of the state never exposed in the output)</span></span> lane, so they can't.</p>
      <div class="diagram-row">
        <article class="diagram-card">
          <h3>SHA-256 (Merkle-Damgaard)</h3>
          <svg viewBox="0 0 520 190" role="img" aria-labelledby="md-title md-desc">
            <title id="md-title">SHA-256 Merkle-Damgaard construction</title>
            <desc id="md-desc">The padded message is split into 512-bit blocks that are compressed one after another, each block mixing into the running chaining value that starts from a fixed IV. The final chaining value is the output hash, which is what makes bare Merkle-Damgaard vulnerable to length-extension attacks.</desc>
            <rect x="12" y="70" width="90" height="40" rx="8"/><text x="57" y="95">Message</text>
            <rect x="128" y="70" width="120" height="40" rx="8"/><text x="188" y="95">Pad 512b</text>
            <rect x="274" y="20" width="100" height="40" rx="8"/><text x="324" y="45">IV</text>
            <rect x="274" y="70" width="100" height="40" rx="8"/><text x="324" y="95">Block 1</text>
            <rect x="396" y="70" width="100" height="40" rx="8"/><text x="446" y="95">Block 2</text>
            <line x1="102" y1="90" x2="128" y2="90"/><line x1="248" y1="90" x2="274" y2="90"/>
            <line x1="374" y1="90" x2="396" y2="90"/><line x1="324" y1="60" x2="324" y2="70"/>
            <rect x="396" y="130" width="100" height="40" rx="8"/><text x="446" y="155">Final Hash</text>
            <line x1="446" y1="110" x2="446" y2="130"/>
          </svg>
          <p>Length extension attack possible on bare MD.</p>
        </article>

        <article class="diagram-card">
          <h3>SHA3-256 / Keccak-256 (Sponge)</h3>
          <svg viewBox="0 0 520 190" role="img" aria-labelledby="sponge-title sponge-desc">
            <title id="sponge-title">SHA3-256 and Keccak-256 sponge construction</title>
            <desc id="sponge-desc">Input is absorbed into a 1600-bit state split into a 1088-bit rate and a 512-bit capacity, then output is squeezed out. The digest does not expose the capacity portion, so it does not provide the complete state needed for this length-extension attack.</desc>
            <rect x="16" y="70" width="90" height="40" rx="8"/><text x="61" y="95">Message</text>
            <rect x="132" y="70" width="120" height="40" rx="8"/><text x="192" y="95">Absorb</text>
            <!-- The divider sits at 1088/1600 of the box height, so the picture
                 agrees with the two numbers printed inside it. Drawn at the
                 midpoint it showed a 50/50 state, contradicting its own labels
                 and the "1600-bit state, split 1088 | 512" row in Section A. -->
            <rect x="278" y="30" width="200" height="120" rx="10"/>
            <line x1="278" y1="112" x2="478" y2="112"/>
            <text x="378" y="76">Rate 1088</text><text x="378" y="136">Capacity 512</text>
            <rect x="132" y="130" width="120" height="40" rx="8"/><text x="192" y="155">Squeeze</text>
            <line x1="106" y1="90" x2="132" y2="90"/><line x1="252" y1="90" x2="278" y2="90"/>
            <line x1="278" y1="150" x2="252" y2="150"/><line x1="132" y1="150" x2="106" y2="150"/>
            <text x="26" y="155">256-bit out</text>
          </svg>
          <p>Both withhold the capacity from the digest. Different suffixes separate SHA3-256 from Keccak-256.</p>
          <p>SHA3-256 has a 256-bit digest and a 512-bit capacity. The generic collision strength is 128 bits because a birthday search compares pairs of digests. The capacity alone would give a higher bound. <a href="https://doi.org/10.6028/NIST.FIPS.202">FIPS 202, Table 4</a>.</p>
        </article>

        <article class="diagram-card">
          <h3>BLAKE3 (Tree)</h3>
          <svg viewBox="0 0 520 190" role="img" aria-labelledby="tree-title tree-desc">
            <title id="tree-title">BLAKE3 binary tree construction</title>
            <desc id="tree-desc">The message is divided into 1024-byte leaf chunks hashed independently, then pairs of chaining values are combined up a binary tree to a single root hash. Independent leaves enable a native parallel speed advantage using CPU cores and SIMD lanes. This page uses single-threaded portable JavaScript, so it does not measure that advantage.</desc>
            <circle cx="60" cy="150" r="14"/><circle cx="150" cy="150" r="14"/>
            <circle cx="240" cy="150" r="14"/><circle cx="330" cy="150" r="14"/>
            <circle cx="105" cy="100" r="14"/><circle cx="285" cy="100" r="14"/>
            <circle cx="195" cy="50" r="16"/>
            <line x1="60" y1="136" x2="105" y2="114"/><line x1="150" y1="136" x2="105" y2="114"/>
            <line x1="240" y1="136" x2="285" y2="114"/><line x1="330" y1="136" x2="285" y2="114"/>
            <line x1="105" y1="86" x2="195" y2="66"/><line x1="285" y1="86" x2="195" y2="66"/>
            <text x="28" y="175">Leaf chunks</text><text x="158" y="28">Root hash</text>
          </svg>
          <p>Independent chunks allow a native parallel speed advantage using multiple threads and SIMD. This page runs single-threaded JavaScript; compare native builds on large inputs to measure that advantage.</p>
        </article>
      </div>

      <div class="lext-demo">
        <h3>Watch length extension actually forge a hash (SHA-256)</h3>
        <p class="mini-note">This is the flagship claim made concrete. Imagine a server that authenticates a message with <code>tag = SHA-256(secret ‖ message)</code> and publishes <code>tag</code>. You (the attacker) never learn <code>secret</code> — only its byte length and <code>tag</code>. Because bare Merkle-Damgard <em>is</em> its internal state, you can resume from <code>tag</code>, append your own bytes, and produce a tag that validates. Every hash below is computed live in your browser; the forgery is proven by recomputing SHA-256 over the reconstructed message from scratch.</p>
        <div class="lext-controls">
          <div class="lext-field">
            <label for="lext-secret">Secret (you would NOT see this — used only to build the proof)</label>
            <input id="lext-secret" type="text" value="secret-key||user=alice&role=guest" autocomplete="off" spellcheck="false" />
          </div>
          <div class="lext-field">
            <label for="lext-append">Data you append (attacker-controlled)</label>
            <input id="lext-append" type="text" value="&role=admin" autocomplete="off" spellcheck="false" />
          </div>
          <button id="lext-btn" type="button">Forge extended hash</button>
        </div>
        <div id="lext-result" class="lext-result" aria-live="polite"></div>
        <p class="mini-note lext-defense"><strong>The fix:</strong> don't use bare <code>SHA-256(secret ‖ message)</code> as a MAC. Use <span class="term">HMAC <span class="term-def">(keyed hash that mixes the secret on an inner and an outer pass, so the published tag is not a resumable internal state)</span></span>, KMAC, or BLAKE3's keyed mode, and verify the tag before acting on the message. Plain SHA3-256 or unkeyed BLAKE3 does not authenticate a sender; resisting this length-extension attack alone does not establish a secure MAC.</p>
      </div>
    </section>

    <section class="panel" id="info-panel">
      <h2>Info Panel</h2>
      <div class="tabs" role="tablist" aria-label="Hash construction info">
        <button class="tab is-active" role="tab" aria-selected="true" aria-controls="panel-md" id="tab-md" data-tab="md">Merkle-Damgaard (SHA-256)</button>
        <button class="tab" role="tab" aria-selected="false" aria-controls="panel-sponge" id="tab-sponge" data-tab="sponge">Sponge (SHA-3 / Keccak)</button>
        <button class="tab" role="tab" aria-selected="false" aria-controls="panel-tree" id="tab-tree" data-tab="tree">Tree Hashing (BLAKE3)</button>
        <button class="tab" role="tab" aria-selected="false" aria-controls="panel-choose" id="tab-choose" data-tab="choose">Choosing a Hash Function</button>
      </div>
      <div class="tab-panel is-active" role="tabpanel" id="panel-md" aria-labelledby="tab-md" data-panel="md">
        <p>SHA-256 processes the padded message one 512-bit block at a time. Each block updates a running <span class="term">chaining value <span class="term-def">(the state carried from block to block)</span></span> that starts from a fixed <span class="term">IV <span class="term-def">(initialization vector — a constant starting value)</span></span>. The final chaining value <em>is</em> the digest, which is exactly why bare Merkle-Damgard leaks enough state for a length-extension attack. HMAC-SHA256 stays safe because the secret key is mixed on both an inner and an outer pass, so the tag is not a resumable state.</p>
        <details class="advanced">
          <summary>Advanced</summary>
          <p>The block compression uses a <a href="#blockcipher-section">Davies–Meyer-style construction</a>: the 64-round block cipher’s output is added, word by word mod 2³², to the previous chaining value, with IV and round constants taken from the fractional parts of square roots and cube roots of the first primes.</p>
        </details>
      </div>
      <div class="tab-panel" role="tabpanel" id="panel-sponge" aria-labelledby="tab-sponge" data-panel="sponge">
        <p>SHA3-256 and Keccak-256 each use a <span class="term">sponge <span class="term-def">(absorb input, then squeeze output, mixing a large fixed state)</span></span>. Each state is split into a <span class="term">rate <span class="term-def">(the part input touches and output comes from)</span></span> of 1088 bits and a <span class="term">capacity <span class="term-def">(a hidden reserve never exposed in the output)</span></span> of 512 bits. Because the capacity is withheld, an attacker cannot reconstruct the internal state from the digest, so the sponge resists length extension by design.</p>
        <details class="advanced">
          <summary>Advanced</summary>
          <p>The permutation is <span class="term">Keccak-f[1600] <span class="term-def">(the 1600-bit fixed permutation applied each round)</span></span>. Rate + capacity always sum to the 1600-bit state width. SHA3-256 and Keccak-256 both use 24 rounds; their input suffixes differ, not their round count. See the comparison above for the suffix encodings.</p>
        </details>
      </div>
      <div class="tab-panel" role="tabpanel" id="panel-tree" aria-labelledby="tab-tree" data-panel="tree">
        <p>BLAKE3 splits the message into 1024-byte leaf chunks, hashes each independently, then combines pairs of <span class="term">chaining values <span class="term-def">(each node's running state)</span></span> up a binary tree to a single root. Because leaves are independent, they hash in parallel across CPU cores.</p>
        <details class="advanced">
          <summary>Advanced</summary>
          <p>The tree is Bao-compatible and supports an <span class="term">XOF <span class="term-def">(extendable-output function — squeeze arbitrarily many output bytes)</span></span> plus keyed and key-derivation (KDF) modes, and maps cleanly onto <span class="term">SIMD <span class="term-def">(single-instruction-multiple-data CPU lanes)</span></span>.</p>
        </details>
      </div>
      <div class="tab-panel" role="tabpanel" id="panel-choose" aria-labelledby="tab-choose" data-panel="choose">
        <ul>
          <li>File fingerprint: BLAKE3; authenticate the expected digest separately</li>
          <li>Password hashing: Argon2id (not these hash functions)</li>
          <li>Message authentication: HMAC-SHA256, KMAC, or BLAKE3 keyed mode</li>
          <li>Protocol compatibility: use the exact named hash; Keccak-256 and SHA3-256 cannot be substituted for each other</li>
          <li>NIST compliance required: SHA-256 or SHA-3</li>
          <li>MD5 and SHA-1: historical demonstrations only; their collision resistance is broken</li>
          <li>Length-extension resistance does not make an unkeyed hash a MAC</li>
        </ul>
        <p>Legacy sources: <a href="https://www.rfc-editor.org/rfc/rfc6151" target="_blank" rel="noreferrer">MD5 security considerations (RFC 6151)</a> and <a href="https://security.googleblog.com/2017/02/announcing-first-sha1-collision.html" target="_blank" rel="noreferrer">the first published SHA-1 collision</a>.</p>
      </div>
      <details>
        <summary>Why this matters</summary>
        <p>SHA-256 and SHA3-256 both produce 256-bit digests, but SHA-3 also specifies other output lengths. Their internal designs differ (<a href="https://doi.org/10.6028/NIST.FIPS.202">FIPS 202</a>). SHA-2 uses a sequential Merkle-Damgaard construction that processes blocks one at a time. SHA-3 uses a sponge that absorbs input and squeezes output, making it immune to length extension attacks by design. BLAKE3 goes further: it is a binary tree of hashes, so it can be computed in parallel across CPU cores. Understanding the construction tells you which attack surface you are accepting.</p>
      </details>
    </section>
    <p class="mini-note">Further reading (secondary explanation): CEO Economy, <a href="https://ceoeconomy.com/article/aes-sha-symmetric-encryption-hashing-explained-quantum-grover">AES and SHA-2, the other half of encryption</a> (10 December 2026). Quantum computers already exist. A fault-tolerant machine can still be too small or slow for Q-Day, when a quantum computer could break a deployed public-key system such as RSA. That capability would not automatically defeat a hash function. For the difference between quantum preimage and collision searches, see the <a href="https://systemslibrarian.github.io/crypto-lab-grover/">Grover lab</a>; a search formula alone is not a practical attack estimate.</p>
    <section class="research-context" id="reduced-sha2" aria-labelledby="sha2-research-heading" style="padding:1.25rem;margin-top:1.5rem;line-height:1.7">
<h2 id="sha2-research-heading">Reduced-round SHA-2 research</h2>
<p><a style="color:inherit;text-decoration:underline" href="https://eprint.iacr.org/2026/232" target="_blank" rel="noopener noreferrer">EUROCRYPT 2026 work, received 12 February 2026</a> reaches 37-step SHA-256 collision attacks.</p>
<p><a style="color:inherit;text-decoration:underline" href="https://eprint.iacr.org/2026/1120" target="_blank" rel="noopener noreferrer">A preprint revised 9 September 2026</a> reports 38-step SHA-256/SHA-512 attacks, a 39-step result for SHA-512 only, and an actual colliding pair for 36-step SHA-256. Work-factor results and a supplied pair are different evidence.</p>
<p><strong>Full SHA-256 has 64 steps; SHA-512 has 80.</strong> These reduced-round results do not establish a full-round collision. This page computes its existing full-round hashes and does not execute the reported attack. For the supplied Table 2 pair, use <a style="color:inherit;text-decoration:underline" href="https://systemslibrarian.github.io/crypto-lab-collision-vault/#sha2-pair-verifier">Collision Vault’s 36-step verifier</a>: it recomputes the reduced compression values and contrasts them with full SHA-256. The pair verification does not reproduce the attack search or the reported work factors. Reviewed 12 October 2026.</p>
</section>
</main>

    <section id="challenge" class="challenge-shell" aria-label="Challenge"></section>

    <dialog id="padding-modal" aria-labelledby="padding-modal-title">
      <h3 id="padding-modal-title">Padding Details</h3>
      <pre id="padding-content"></pre>
      <button id="close-modal" type="button">Close</button>
    </dialog>
    <div id="aria-live-region" class="sr-only" aria-live="polite" aria-atomic="true"></div>
  `;
}

function wireTabs(root: HTMLElement): void {
  const tabs = Array.from(root.querySelectorAll<HTMLButtonElement>('.tab'));
  const panels = Array.from(root.querySelectorAll<HTMLElement>('.tab-panel'));

  function activateTab(tab: HTMLButtonElement): void {
    tabs.forEach((button) => {
      button.classList.remove('is-active');
      button.setAttribute('aria-selected', 'false');
      button.setAttribute('tabindex', '-1');
    });
    panels.forEach((panel) => panel.classList.remove('is-active'));

    tab.classList.add('is-active');
    tab.setAttribute('aria-selected', 'true');
    tab.removeAttribute('tabindex');
    tab.focus();

    const target = tab.dataset.tab;
    root.querySelector<HTMLElement>(`.tab-panel[data-panel="${target}"]`)?.classList.add('is-active');
  }

  tabs.forEach((tab, index) => {
    if (!tab.classList.contains('is-active')) {
      tab.setAttribute('tabindex', '-1');
    }
    tab.addEventListener('click', () => activateTab(tab));
    tab.addEventListener('keydown', (event: KeyboardEvent) => {
      let nextIndex = index;
      if (event.key === 'ArrowRight') { nextIndex = (index + 1) % tabs.length; }
      else if (event.key === 'ArrowLeft') { nextIndex = (index - 1 + tabs.length) % tabs.length; }
      else if (event.key === 'Home') { nextIndex = 0; }
      else if (event.key === 'End') { nextIndex = tabs.length - 1; }
      else { return; }
      event.preventDefault();
      activateTab(tabs[nextIndex]);
    });
  });
}

function announce(message: string): void {
  const liveRegion = document.getElementById('aria-live-region');
  if (!liveRegion) return;
  liveRegion.textContent = '';
  setTimeout(() => {
    liveRegion.textContent = message;
  }, 50);
}

async function copyHash(event: Event): Promise<void> {
  const target = event.target as HTMLElement | null;
  if (!target || !target.classList.contains('copy-btn')) {
    return;
  }
  const hex = target.getAttribute('data-copy') ?? '';
  try {
    await navigator.clipboard.writeText(hex);
    target.textContent = 'Copied';
    announce('Hash copied to clipboard');
  } catch {
    target.textContent = 'Failed';
    announce('Copy failed');
  }
  setTimeout(() => {
    target.textContent = 'Copy';
  }, 900);
}

function renderInputStrip(host: HTMLElement, message: string, bitPosition: number): void {
  const strip = inputBitStrip(message, bitPosition);
  if (strip.totalBits === 0) {
    host.innerHTML = '<p class="empty-state">Add a message above to see its input bits.</p>';
    host.setAttribute('aria-label', 'Input bit strip: message is empty');
    return;
  }
  const endBit = strip.startBit + strip.bits.length - 1;
  const truncated = strip.bits.length < strip.totalBits;
  host.setAttribute(
    'aria-label',
    `Input bit strip: ${strip.totalBits} bits, bit ${bitPosition} flipped (highlighted).` +
      (truncated ? ` Showing bits ${strip.startBit}–${endBit} only.` : ''),
  );
  host.innerHTML =
    (strip.startBit > 0 ? '<span class="ibit-more">…</span>' : '') +
    strip.bits
      .map(
        (b) =>
          `<span class="ibit ${b.value ? 'ibit-1' : 'ibit-0'}${b.flipped ? ' ibit-flip' : ''}" title="${b.flipped ? `original bit = ${b.value}, flipped bit = ${1 - b.value}` : `input bit = ${b.value}`}">${b.value}</span>`,
      )
      .join('') +
    (endBit < strip.totalBits - 1 ? '<span class="ibit-more">…</span>' : '');
}

/**
 * One sentence describing WHICH input bits the sweep actually flipped, used
 * verbatim by the summary, the chart's aria-label and the announcement so all
 * three describe the same population.
 *
 * The engine caps the sweep at DIST_MAX_BITS flips and samples every `step`th
 * bit above it. "Flip every input bit" is therefore only true at or below the
 * cap: a 1 kB paste flips half the bits, a 12 kB one flips 4.17% of them.
 */
function describeSweepScope(dist: AvalancheDistribution): string {
  return dist.step === 1
    ? `every one of the message's ${dist.totalBits} input bits`
    : `a sample: every ${ordinal(dist.step)} of the message's ${dist.totalBits} input bits, ` +
        `because the sweep caps at ${DIST_MAX_BITS} flips`;
}

function ordinal(n: number): string {
  const tens = n % 100;
  if (tens >= 11 && tens <= 13) return `${n}th`;
  return `${n}${['th', 'st', 'nd', 'rd'][n % 10] ?? 'th'}`;
}

/**
 * Renders the sweep and returns exactly what it rendered, so the announcement
 * is derived from the same computation instead of a second, independent one
 * that can disagree with what is on screen (it used to: an empty message
 * rendered "add a message" while announcing a mean of 0% "clustered near 50%").
 */
function renderDistribution(
  host: HTMLElement,
  message: string,
  algo: HashAlgorithm,
): AvalancheDistribution | null {
  if (message.length === 0) {
    host.innerHTML = '<p class="empty-state">Add a message above to run the sweep.</p>';
    return null;
  }
  const dist = avalancheDistribution(message, algo);
  const maxCount = Math.max(1, ...dist.buckets);
  const bars = dist.buckets
    .map((count, i) => {
      const lo = (i * dist.bucketSize).toFixed(0);
      const hi = ((i + 1) * dist.bucketSize).toFixed(0);
      const h = Math.round((count / maxCount) * 100);
      const near50 = i * dist.bucketSize <= 50 && (i + 1) * dist.bucketSize > 50;
      return `<div class="hist-bar${near50 ? ' hist-mid' : ''}" style="height:${h}%" title="${lo}–${hi}% output diff: ${count} flips"></div>`;
    })
    .join('');
  const scope = describeSweepScope(dist);
  host.innerHTML = `
    <p class="dist-summary">${dist.percents.length} single-bit flips · ${scope} · mean <strong>${dist.mean.toFixed(1)}%</strong> · range ${dist.min.toFixed(1)}–${dist.max.toFixed(1)}% · the 50% column is highlighted.</p>
    <div class="hist" role="img" aria-label="${escapeHtml(algo)}: distribution of output-diff percent over ${dist.percents.length} single-bit input flips, ${scope}. Mean ${dist.mean.toFixed(1)} percent, range ${dist.min.toFixed(1)} to ${dist.max.toFixed(1)} percent, tightly clustered near 50 percent.">${bars}</div>
    <div class="hist-axis"><span>0%</span><span>50%</span><span>100%</span></div>
  `;
  return dist;
}

/**
 * Renders the forgery and returns exactly what it rendered (null when nothing
 * was forged), so the announcement cannot claim a success the panel does not
 * show — it used to announce "length extension succeeded" for an empty secret,
 * because the announcement re-ran the attack against a substituted secret.
 */
function renderLengthExtension(
  host: HTMLElement,
  secret: string,
  append: string,
): LengthExtensionResult | null {
  if (secret.length === 0) {
    host.innerHTML = '<p class="empty-state">Enter a non-empty secret to run the forgery.</p>';
    return null;
  }
  const r = lengthExtend(secret, append);
  const verdict = r.verified
    ? '<span class="lext-ok">✓ VERIFIED — the forged hash equals SHA-256 of the reconstructed message, computed from scratch. A real, valid forgery.</span>'
    : '<span class="lext-bad">✗ Mismatch (unexpected).</span>';
  host.innerHTML = `
    <dl class="lext-facts">
      <dt>1. Published tag (all you legitimately hold)</dt>
      <dd><code>${r.originalDigest}</code><br><span class="lext-meta">plus the length: ${r.originalLen} bytes. The secret bytes themselves are never used to build this forgery.</span></dd>
      <dt>2. Glue padding you can reconstruct from the length alone</dt>
      <dd><code>${r.gluePaddingHex}</code></dd>
      <dt>3. Your appended bytes</dt>
      <dd><code>${escapeHtml(r.appended)}</code></dd>
      <dt>4. Forged tag (resumed from the published tag, secret never seen)</dt>
      <dd><code class="lext-forged">${r.forgedHash}</code></dd>
      <dt>5. Independent check: SHA-256(secret ‖ glue ‖ append) from scratch</dt>
      <dd><code>${r.verifyHash}</code></dd>
    </dl>
    <p class="lext-verdict">${verdict}</p>
  `;
  return r;
}

export function initHashZoo(): void {
  const app = document.querySelector<HTMLDivElement>('#app');
  if (!app) {
    return;
  }

  // In front of the three blocks index.html already holds -- Further reading, Related demos and
  // the scripture footer -- which close the page.
  app.insertAdjacentHTML('afterbegin', buildAppHtml());
  mountBlockCipherSection(app.querySelector<HTMLElement>('#info-panel')!);
  const challenge = app.querySelector<HTMLElement>('#challenge');
  if (!challenge) throw new Error('The Challenge shell is required.');
  mountHashZooChallenge(challenge);
  mountExhibitStrip(app);

  const normalizeChallengeHash = (): void => {
    if (location.hash !== '#student-adversary' && location.hash !== '#attack-challenge') return;
    history.replaceState(null, '', `${location.pathname}${location.search}#challenge`);
    challenge.scrollIntoView({ block: 'start' });
  };
  normalizeChallengeHash();
  window.addEventListener('hashchange', normalizeChallengeHash);

  // The Further reading section's old address, kept for shared links.
  const landOnFurtherReading = (): void => {
    if (location.hash !== '#lecture-reading') return;
    history.replaceState(null, '', `${location.pathname}${location.search}#further-reading`);
    document.getElementById('further-reading')?.scrollIntoView({ block: 'start' });
  };
  landOnFurtherReading();
  window.addEventListener('hashchange', landOnFurtherReading);

  // Inline jargon definitions are revealed on :hover/:focus-within. Without a
  // tab stop the .term span can never receive focus, so keyboard-only users
  // could not read them (WCAG 2.1.1).
  app.querySelectorAll<HTMLElement>('.term').forEach((term) => {
    term.setAttribute('tabindex', '0');
  });

  const messageInput = app.querySelector<HTMLTextAreaElement>('#message-input');
  const hashBtn = app.querySelector<HTMLButtonElement>('#hash-btn');
  const resultsBody = app.querySelector<HTMLTableSectionElement>('#hash-results');
  const slider = app.querySelector<HTMLInputElement>('#bit-slider');
  const bitValue = app.querySelector<HTMLOutputElement>('#bit-value');
  const bitLabel = app.querySelector<HTMLParagraphElement>('#bit-label');
  const liveRegion = app.querySelector<HTMLElement>('#aria-live-region');
  const messagePreview = app.querySelector<HTMLParagraphElement>('#message-preview');
  const analyzeBtn = app.querySelector<HTMLButtonElement>('#analyze-btn');
  const grids = app.querySelector<HTMLDivElement>('#avalanche-grids');
  const paddingBtn = app.querySelector<HTMLButtonElement>('#padding-btn');
  const modal = app.querySelector<HTMLDialogElement>('#padding-modal');
  const closeModalBtn = app.querySelector<HTMLButtonElement>('#close-modal');
  const paddingContent = app.querySelector<HTMLElement>('#padding-content');

  // New teaching elements (optional — guarded individually so a missing one
  // never breaks the core comparison/avalanche experience).
  const introInput = app.querySelector<HTMLInputElement>('#intro-input');
  const introHash = app.querySelector<HTMLElement>('#intro-hash');
  const timingHost = app.querySelector<HTMLElement>('#timing-grid-host');
  const inputStripHost = app.querySelector<HTMLElement>('#input-strip');
  const distAlgo = app.querySelector<HTMLSelectElement>('#dist-algo');
  const distBtn = app.querySelector<HTMLButtonElement>('#dist-btn');
  const distResult = app.querySelector<HTMLElement>('#dist-result');
  const lextSecret = app.querySelector<HTMLInputElement>('#lext-secret');
  const lextAppend = app.querySelector<HTMLInputElement>('#lext-append');
  const lextBtn = app.querySelector<HTMLButtonElement>('#lext-btn');
  const lextResult = app.querySelector<HTMLElement>('#lext-result');

  if (
    !messageInput ||
    !hashBtn ||
    !resultsBody ||
    !slider ||
    !bitValue ||
    !bitLabel ||
    !liveRegion ||
    !messagePreview ||
    !analyzeBtn ||
    !grids ||
    !paddingBtn ||
    !modal ||
    !closeModalBtn ||
    !paddingContent
  ) {
    return;
  }

  const runHash = (options: { announceResult?: boolean } = {}): void => {
    const results = hashAll(messageInput.value);
    resultsBody.innerHTML = makeHashRows(results);
    if (timingHost) {
      timingHost.innerHTML = makeTimingHtml(results);
    }
    if (options.announceResult) {
      const byteCount = new TextEncoder().encode(messageInput.value).byteLength;
      announce(
        `Hashed ${byteCount} UTF-8 ${byteCount === 1 ? 'byte' : 'bytes'}. ` +
          `SHA-256 ${formatMicros(results.sha256.timeMs)}, ` +
          `SHA3-256 ${formatMicros(results.sha3.timeMs)}, ` +
          `Keccak-256 ${formatMicros(results.keccak.timeMs)}, ` +
          `BLAKE3 ${formatMicros(results.blake3.timeMs)}, ` +
          `MD5 ${formatMicros(results.md5.timeMs)}, ` +
          `SHA-1 ${formatMicros(results.sha1.timeMs)}.`,
      );
    }
  };

  const updateSliderContext = (): void => {
    const max = maxBitPosition(messageInput.value);
    const hasMessage = messageInput.value.length > 0;
    const caption = app.querySelector<HTMLElement>('#input-bit-caption');
    if (caption) caption.textContent = hasMessage
      ? 'Original input bits. One bit is flipped (highlighted) for the comparison below.'
      : 'The input is empty. There is no bit to flip.';
    slider.max = String(max);
    slider.disabled = !hasMessage;
    const clamped = Math.min(Number(slider.value), max);
    slider.value = String(clamped);
    bitValue.textContent = hasMessage ? `bit ${clamped} / ${max}` : 'no message';
    messagePreview.textContent = `Message: ${messageInput.value || '(empty)'}`;
    const summary = describeBitFlip(messageInput.value, clamped).summary;
    bitLabel.textContent = summary;
    slider.setAttribute('aria-valuetext', summary);
    if (inputStripHost) {
      renderInputStrip(inputStripHost, messageInput.value, clamped);
    }
  };

  let avalancheRendered = false;
  const runAvalanche = (options: { announceResult?: boolean } = {}): void => {
    if (messageInput.value.length === 0) {
      grids.innerHTML = '<p class="empty-state">Add a message above to analyze the avalanche effect.</p>';
      return;
    }

    avalancheRendered = true;
    const bitPosition = Number(slider.value);
    const result = avalancheAnalysis(messageInput.value, bitPosition);
    grids.innerHTML = [
      renderGrid(result.sha256, 'sha256'),
      renderGrid(result.sha3, 'sha3-256'),
      renderGrid(result.keccak, 'keccak-256'),
      renderGrid(result.blake3, 'blake3'),
      renderGrid(result.md5, 'md5'),
      renderGrid(result.sha1, 'sha-1'),
    ].join('');
    if (options.announceResult) {
      announce(
        `Flipped bit ${bitPosition}. Output bits changed: ` +
          `SHA-256 ${result.sha256.diffPercent.toFixed(1)} percent, ` +
          `SHA3-256 ${result.sha3.diffPercent.toFixed(1)} percent, ` +
          `Keccak-256 ${result.keccak.diffPercent.toFixed(1)} percent, ` +
          `BLAKE3 ${result.blake3.diffPercent.toFixed(1)} percent, ` +
          `MD5 ${result.md5.diffPercent.toFixed(1)} percent, ` +
          `SHA-1 ${result.sha1.diffPercent.toFixed(1)} percent.`,
      );
    }
    requestAnimationFrame(() => {
      requestAnimationFrame(() => {
        grids.querySelectorAll('.bit-cell').forEach((cell) => {
          cell.classList.add('visible');
        });
      });
    });
  };

  const showPadding = (): void => {
    const info = paddingInfo(messageInput.value);
    // "padded block" was singular for a dump that is one 512-bit block only up
    // to 55 message bytes; at 56 it becomes two, and the default 43-byte
    // message is one keystroke away from that. Name the real block count.
    const blocks = info.sha256Padding.length / 128;
    paddingContent.textContent = [
      `SHA-256 padded message — ${blocks} block${blocks === 1 ? '' : 's'} of 512 bits:\n${info.sha256Padding}`,
      `SHA-3 rate: ${info.sha3Rate} bits`,
      `SHA-3 capacity: ${info.sha3Capacity} bits`,
      `Keccak-256 uses the same rate and capacity. Byte-aligned suffix/padding encoding: Keccak-256 0x01; SHA3-256 0x06.`,
    ].join('\n\n');
    modal.showModal();
  };

  // Retire a rendered sweep whose message (or algorithm) has moved on. Guarded
  // on the histogram actually being present so holding a key down does not
  // rewrite the placeholder — and re-announce it — once per keystroke.
  const invalidateSweep = (): void => {
    if (distResult?.querySelector('.hist')) {
      distResult.innerHTML = SWEEP_PLACEHOLDER;
    }
  };
  const invalidateForgery = (): void => {
    if (lextResult?.querySelector('.lext-facts')) {
      lextResult.innerHTML = FORGERY_STALE;
    }
  };

  hashBtn.addEventListener('click', () => runHash({ announceResult: true }));
  analyzeBtn.addEventListener('click', () => runAvalanche({ announceResult: true }));
  slider.addEventListener('input', () => {
    updateSliderContext();
    runAvalanche();
  });
  messageInput.addEventListener('input', () => {
    updateSliderContext();
    runHash();
    runAvalanche();
    invalidateSweep();
  });
  distAlgo?.addEventListener('change', invalidateSweep);
  lextSecret?.addEventListener('input', invalidateForgery);
  lextAppend?.addEventListener('input', invalidateForgery);

  // Intro "what is a hash?" live one-liner.
  if (introInput && introHash) {
    const paintIntro = (): void => {
      introHash.textContent = oneLineHash(introInput.value).short;
      introHash.setAttribute('title', oneLineHash(introInput.value).full);
    };
    introInput.addEventListener('input', paintIntro);
    paintIntro();
  }

  // Avalanche distribution sweep (flip every input bit).
  if (distBtn && distAlgo && distResult) {
    distBtn.addEventListener('click', () => {
      const selected = distAlgo.value;
      if (selected !== 'sha256' && selected !== 'sha3' && selected !== 'keccak' && selected !== 'blake3' && selected !== 'md5' && selected !== 'sha1') {
        const message = 'Choose a supported algorithm to run the sweep.';
        distResult.textContent = message;
        announce(message);
        return;
      }
      const algo = selected;
      const d = renderDistribution(distResult, messageInput.value, algo);
      if (!d) {
        announce('Add a message above to run the sweep.');
        return;
      }
      announce(
        `Swept ${d.percents.length} single-bit flips for ${algo}, ${describeSweepScope(d)}. ` +
          `Mean ${d.mean.toFixed(1)} percent output diff, clustered near 50 percent.`,
      );
    });
  }

  // Length-extension forgery demo.
  if (lextBtn && lextSecret && lextAppend && lextResult) {
    lextBtn.addEventListener('click', () => {
      const r = renderLengthExtension(lextResult, lextSecret.value, lextAppend.value);
      if (!r) {
        announce('Enter a non-empty secret to run the forgery.');
        return;
      }
      announce(
        r.verified
          ? 'Length extension succeeded: the forged SHA-256 tag validates against the reconstructed message.'
          : 'Length extension failed: the forged tag did not match the from-scratch recompute.',
      );
    });
  }

  paddingBtn.addEventListener('click', showPadding);
  closeModalBtn.addEventListener('click', () => modal.close());
  modal.addEventListener('click', (event) => {
    if (event.target === modal) {
      modal.close();
    }
  });

  app.addEventListener('click', (event) => {
    void copyHash(event);
  });

  wireTabs(app);

  updateSliderContext();
  runHash();

  // Show the length-extension forgery on load so the flagship proof is visible
  // without a click; the sweep waits for a click since it is heavier.
  if (lextResult && lextSecret && lextAppend) {
    renderLengthExtension(lextResult, lextSecret.value, lextAppend.value);
  }
  if (distResult) {
    distResult.innerHTML = SWEEP_PLACEHOLDER;
  }

  // The avalanche grid is below the fold and heavy (3 x 256 animated cells).
  // Render it lazily when it scrolls into view so it stays off the initial
  // load's critical path; interacting with the controls renders it too.
  const renderAvalancheOnce = (): void => {
    if (!avalancheRendered) {
      runAvalanche();
    }
  };
  const avalancheSection = app.querySelector<HTMLElement>('#avalanche-section');
  if (typeof IntersectionObserver === 'function' && avalancheSection) {
    const observer = new IntersectionObserver(
      (entries, obs) => {
        if (entries.some((entry) => entry.isIntersecting)) {
          obs.disconnect();
          renderAvalancheOnce();
        }
      },
      { rootMargin: '200px' },
    );
    observer.observe(avalancheSection);
  } else {
    renderAvalancheOnce();
  }
}
