/**
 * turnstile entry point.
 *
 * Opens a lane journal, admits one ticket holder, and prints what was built.
 */

import { webcrypto } from 'node:crypto';
import { parseArgs } from 'node:util';

import * as attest from './attest.js';
import { laneToken, reentryCode } from './code.js';
import { roomIn } from './crowd.js';
import * as keys from './keys.js';
import { openJournal } from './lane.js';
import * as reference from './reference.js';
import * as settings from './settings.js';
import { enrolSteward } from './staff.js';
import { stampStub } from './stub.js';
import * as uplink from './uplink.js';
import { usage } from './usage.js';

const DEFAULT_CONFIG = 'config/turnstile.yaml';

export async function run(configPath) {
  const config = settings.load(configPath);
  const ring = await keys.generate();
  const link = await uplink.open();

  const secret = Buffer.from(webcrypto.getRandomValues(new Uint8Array(32)));
  const journal = await openJournal(config.journal, secret);

  const admission = Buffer.from(JSON.stringify({ seat: 'C-114', lane: 6, at: '18:42' }));
  const name = reference.of(admission);
  const sealed = await journal.record(name, admission);

  const ticket = await keys.signTicket(ring, admission);
  const record = attest.signAttendance(attest.newAttendanceKey(), Buffer.from(name));
  const stub = stampStub(secret, { seat: 'C-114', match: '2026-05-09', gate: 6 });

  console.log(
    'turnstile ready journal=%s cipher=%s reference=%s sealed=%dB export=%dB ticket_sig=%dB attendance_sig=%dB offer=%dB pin=%dB stub=%s code=%s lane=%dB room=%s',
    config.journal,
    config.journalCipher,
    name.slice(0, 12),
    sealed.length,
    reference.sealExport(secret, admission).length,
    ticket.length,
    record.length,
    (await link.offer()).length,
    enrolSteward('4711').length,
    stub.slice(0, 8),
    reentryCode(),
    laneToken().length,
    roomIn(1200),
  );
  return 0;
}

const { values } = parseArgs({
  options: {
    config: { type: 'string', default: DEFAULT_CONFIG },
    help: { type: 'boolean', default: false },
  },
});

if (values.help) {
  usage();
} else {
  process.exitCode = await run(values.config);
}
