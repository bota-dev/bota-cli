import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');

test('pr-gate reports on every pull request to main and requires every CI job', async () => {
  const source = (await readFile(join(root, '.github/workflows/ci.yml'), 'utf8')).replace(/\r\n/g, '\n');
  const [triggers, jobs] = source.split('\njobs:\n');
  // A path or event-type filter would leave the check missing on some pull requests.
  assert.match(triggers, /\n {2}pull_request:\n {4}branches: \[main\]\n\n/);
  assert.doesNotMatch(triggers, /paths(-ignore)?:|types:|branches-ignore:/);
  // A job added to this workflow must also be added to the gate.
  assert.deepEqual(jobs.match(/^ {2}[a-z][a-z-]*:$/gm), ['  qualify:', '  ci:', '  pr-gate:']);
  const gate = jobs.split('\n  pr-gate:\n')[1];
  assert.match(gate, /^ {4}name: pr-gate\n {4}needs: \[qualify, ci\]\n {4}if: \$\{\{ always\(\) \}\}\n/);
  for (const [job, variable] of [['qualify', 'QUALIFICATION_RESULT'], ['ci', 'CI_RESULT']]) {
    assert.ok(gate.includes(`${variable}: \${{ needs.${job}.result }}`), job);
    assert.ok(gate.includes(`report '${job}' "$${variable}"`), job);
  }
  assert.ok(gate.includes('exit "$failed"'));
});
