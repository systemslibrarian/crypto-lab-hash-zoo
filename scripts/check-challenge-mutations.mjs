/** Tier-A mutations for every free-start preimage acceptance condition. */
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import {
  cpSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const temporary = mkdtempSync(join(tmpdir(), 'hash-zoo-challenge-mutations-'));
const sourceFile = 'src/challenge/free-start-preimage.ts';
const testFile = 'src/challenge/free-start-preimage.test.ts';
const original = readFileSync(join(root, sourceFile), 'utf8');

const contractOwner = 'pins one info call, one inverse query and an exact 16-byte answer';
const recoveryOwner = 'accepts the one-decryption preimage and rejects a fixed control';
const schemaOwner = 'enforces strict info, inverse and result schemas';
const evidenceOwner = 'requires exact equality, target reproduction and a strict feed-forward mismatch';
const infoOwner = 'info() discloses only the public message block, target and limits';
const freshOwner = 'draws a fresh message block and a fresh hidden input in every game';
const explainOwner = 'explains every result with its own text and title';
const parityOwner = 'plays every shared case of python/fixtures/rules.json as the kit does';

const mutations = [
  ['block width reduced', 'export const BLOCK_BYTES = 16;', 'export const BLOCK_BYTES = 15;', contractOwner],
  ['inverse budget widened', 'export const INVERSE_BUDGET = 1;', 'export const INVERSE_BUDGET = 2;', contractOwner],
  [
    'second info call accepted',
    'publicLimit: INFO_BUDGET,',
    'publicLimit: 2,',
    schemaOwner,
  ],
  [
    '15-byte inverse input accepted',
    "readBytes(argument, 'oracle.inverse(block)', { exact: BLOCK_BYTES });",
    "readBytes(argument, 'oracle.inverse(block)', { exact: BLOCK_BYTES - 1 });",
    schemaOwner,
  ],
  [
    '15-byte answer accepted',
    "readBytes(raw, 'recover(oracle) result', { exact: BLOCK_BYTES });",
    "readBytes(raw, 'recover(oracle) result', { exact: BLOCK_BYTES - 1 });",
    schemaOwner,
  ],
  [
    'zero-preimage control admitted',
    'if (isZeroBlock(expectedPreimage)) {',
    'if (false && isZeroBlock(expectedPreimage)) {',
    schemaOwner,
  ],
  [
    'inverse query re-encrypts its result',
    'return aesDecryptBlock(messageBlock, ciphertext);',
    'return aesEncryptBlock(messageBlock, aesDecryptBlock(messageBlock, ciphertext));',
    recoveryOwner,
  ],
  [
    'exact preimage comparison inverted',
    'const exact = equalBytes(answer, expectedPreimage);',
    'const exact = !equalBytes(answer, expectedPreimage);',
    evidenceOwner,
  ],
  [
    'target comparison inverted',
    'const targetMatches = equalBytes(aesEncryptBlock(messageBlock, answer), target);',
    'const targetMatches = !equalBytes(aesEncryptBlock(messageBlock, answer), target);',
    evidenceOwner,
  ],
  [
    'feed-forward strict mismatch inverted',
    'const feedForwardBlocksShortcut = !equalBytes(daviesMeyer(messageBlock, answer), target);',
    'const feedForwardBlocksShortcut = equalBytes(daviesMeyer(messageBlock, answer), target);',
    evidenceOwner,
  ],
  [
    'exact condition removed from win',
    'won: exact\n      && targetMatches',
    'won: true\n      && targetMatches',
    evidenceOwner,
  ],
  [
    'target condition removed from win',
    '&& targetMatches\n      && feedForwardBlocksShortcut',
    '&& feedForwardBlocksShortcut',
    evidenceOwner,
  ],
  [
    'feed-forward condition removed from win',
    '&& feedForwardBlocksShortcut\n      && infoCalls === INFO_BUDGET',
    '&& infoCalls === INFO_BUDGET',
    evidenceOwner,
  ],
  [
    'info-call condition removed from win',
    '&& infoCalls === INFO_BUDGET\n      && inverseCalls === INVERSE_BUDGET',
    '&& inverseCalls === INVERSE_BUDGET',
    evidenceOwner,
  ],
  [
    'inverse-call condition removed from win',
    '&& inverseCalls === INVERSE_BUDGET,',
    ',',
    evidenceOwner,
  ],
  [
    'inverse calls not counted from the log',
    "const inverseCalls = log.filter((entry) => entry.method === 'inverse').length;",
    'const inverseCalls = INVERSE_BUDGET;',
    evidenceOwner,
  ],
  [
    'info() argument check removed',
    "if (!noArgument(argument)) throw new TypeError('Call oracle.info() with no argument.');",
    "if (false && !noArgument(argument)) throw new TypeError('Call oracle.info() with no argument.');",
    schemaOwner,
  ],
  [
    'info() leaks the hidden input as the message block',
    'message_block: messageBlock.slice(),',
    'message_block: expectedPreimage.slice(),',
    infoOwner,
  ],
  [
    'info() leaks the hidden input as the target',
    'target: target.slice(),',
    'target: expectedPreimage.slice(),',
    infoOwner,
  ],
  [
    'message block fixed for every game',
    '? freshBlock()',
    '? new Uint8Array(BLOCK_BYTES).fill(7)',
    freshOwner,
  ],
  [
    'hidden input fixed for every game',
    '? freshNonZeroBlock()',
    '? freshNonZeroBlock().fill(9)',
    freshOwner,
  ],
  [
    'win title shown for a loss',
    'title: result.won ? WIN_TITLE : LOSS_TITLE,',
    'title: WIN_TITLE,',
    parityOwner,
  ],
  [
    'wrong-answer text skipped',
    'if (!result.exact) {',
    'if (false) {',
    explainOwner,
  ],
  [
    'target text skipped',
    'if (!result.targetMatches) {',
    'if (false) {',
    explainOwner,
  ],
  [
    'feed-forward text skipped',
    'if (!result.feedForwardBlocksShortcut) {',
    'if (false) {',
    explainOwner,
  ],
];

function run(command, args) {
  return spawnSync(command, args, {
    cwd: temporary,
    encoding: 'utf8',
    timeout: 600_000,
    maxBuffer: 32 * 1024 * 1024,
  });
}

function requirePass(command, args, label) {
  const result = run(command, args);
  if (result.error || result.status !== 0) {
    throw new Error(`${label}\n${result.stdout}\n${result.stderr}`);
  }
  return result;
}

function artifactHash() {
  const dist = join(temporary, 'dist');
  const files = [];
  const walk = (directory) => {
    for (const entry of readdirSync(directory).sort()) {
      const path = join(directory, entry);
      if (statSync(path).isDirectory()) walk(path);
      else files.push(path);
    }
  };
  walk(dist);
  const hash = createHash('sha256');
  for (const file of files) {
    hash.update(relative(dist, file));
    hash.update(readFileSync(file));
  }
  return hash.digest('hex');
}

const build = () => {
  requirePass('npm', ['run', 'build'], 'production build failed');
  return artifactHash();
};
const test = () => run('npx', ['vitest', 'run', testFile, '--reporter=default', '--reporter=json', '--outputFile.json=mutation-logs/result.json']);
/** Names of the tests that failed in the last run (the default report also names tests that passed). */
const failedTests = () => {
  const report = JSON.parse(readFileSync(join(temporary, 'mutation-logs/result.json'), 'utf8'));
  return report.testResults
    .flatMap((file) => file.assertionResults)
    .filter((result) => result.status === 'failed')
    .map((result) => result.title);
};
const restore = () => writeFileSync(join(temporary, sourceFile), original);
const skipped = new Set([
  '.git', 'node_modules', 'dist', 'coverage', 'test-results', 'playwright-report',
  'mutation-logs', '__pycache__',
]);
const evidence = {
  recordedAt: new Date().toISOString(),
  source: sourceFile,
  expectedMutationCount: mutations.length,
  baselinePassed: false,
  baselineArtifactSha256: '',
  sourceSha256: createHash('sha256').update(original).digest('hex'),
  mutations: [],
  restored: false,
  restoredArtifactSha256: '',
  allKilled: false,
};

try {
  cpSync(root, temporary, {
    recursive: true,
    filter: (path) => !relative(root, path).split(/[\\/]/).some((part) => skipped.has(part)),
  });
  symlinkSync(join(root, 'node_modules'), join(temporary, 'node_modules'), 'dir');

  const baselineTest = test();
  if (baselineTest.status !== 0) {
    throw new Error(`baseline focused test failed\n${baselineTest.stdout}\n${baselineTest.stderr}`);
  }
  evidence.baselinePassed = true;
  evidence.baselineArtifactSha256 = build();

  for (const [name, before, after, owner] of mutations) {
    restore();
    const current = readFileSync(join(temporary, sourceFile), 'utf8');
    if (current.split(before).length !== 2) throw new Error(`${name}: mutation anchor must occur exactly once`);
    writeFileSync(join(temporary, sourceFile), current.replace(before, after));
    const mutantArtifactSha256 = build();
    if (mutantArtifactSha256 === evidence.baselineArtifactSha256) {
      throw new Error(`${name}: production artifact did not change`);
    }
    const result = test();
    const output = result.stdout + result.stderr;
    if (result.status === 0 || !failedTests().includes(owner) || !/AssertionError|expected|Error:/.test(output)) {
      throw new Error(`${name}: named owner did not kill the mutant\n${output}`);
    }
    evidence.mutations.push({ name, owner, mutantArtifactSha256, killed: true });
    console.log(`KILLED: ${name} (${owner}).`);
  }

  restore();
  const restoredTest = test();
  evidence.restoredArtifactSha256 = build();
  evidence.restored = restoredTest.status === 0
    && evidence.restoredArtifactSha256 === evidence.baselineArtifactSha256
    && readFileSync(join(temporary, sourceFile), 'utf8') === original
    && readFileSync(join(root, sourceFile), 'utf8') === original;
  if (!evidence.restored) throw new Error('restoration did not return the exact source, artifact and passing test');
  evidence.allKilled = evidence.mutations.length === mutations.length;
  writeFileSync(join(root, 'mutation-evidence-challenge.json'), `${JSON.stringify(evidence, null, 2)}\n`);
  console.log(`All ${mutations.length} Challenge mutations were killed; exact artifact and focused tests restored.`);
} finally {
  rmSync(temporary, { recursive: true, force: true });
}
