/**
 * Build check: the sources parse, and the minified stub module behaves as the
 * source it was made from.
 */

import { strict as assert } from 'node:assert';
import { execFileSync } from 'node:child_process';
import { readdirSync } from 'node:fs';

import * as source from '../src/stub.js';
import * as minified from '../src/stub.min.js';

for (const name of readdirSync('src').filter((entry) => entry.endsWith('.js'))) {
  execFileSync(process.execPath, ['--check', `src/${name}`], { stdio: 'inherit' });
}

assert.deepEqual(Object.keys(minified).sort(), Object.keys(source).sort());

const tickets = [
  { seat: 'C-114', match: '2026-05-09', gate: 6 },
  { seat: 'A-1', match: '2026-05-16', gate: 12 },
  { seat: '', match: '', gate: 0 },
];

for (const [index, ticket] of tickets.entries()) {
  const key = Buffer.alloc(32, index + 1);
  const mark = source.stampStub(key, ticket);
  const other = { ...ticket, gate: ticket.gate + 1 };

  assert.equal(minified.stampStub(key, ticket), mark);
  for (const { verifyStub } of [source, minified]) {
    assert.equal(verifyStub(key, ticket, mark), true);
    assert.equal(verifyStub(key, other, mark), false);
    assert.equal(verifyStub(key, ticket, mark.slice(1)), false);
  }
}

console.log(`build ok: stub.min.js stamps and verifies ${tickets.length} stubs as stub.js does`);
