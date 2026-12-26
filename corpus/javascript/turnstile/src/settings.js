/**
 * Runtime settings, read from config/turnstile.yaml.
 *
 * Only the flat `section.key` subset is supported; a full YAML parser is not
 * worth the dependency for a dozen scalars.
 */

import { readFileSync } from 'node:fs';

function readFlatYaml(path) {
  const values = new Map();
  let section = '';

  for (const raw of readFileSync(path, 'utf8').split('\n')) {
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    const separator = trimmed.indexOf(':');
    if (separator < 0) continue;

    const key = trimmed.slice(0, separator).trim();
    const value = trimmed.slice(separator + 1).trim().replace(/^["']|["']$/g, '');

    if (!value) {
      section = key;
      continue;
    }
    values.set(`${section}.${key}`, value);
  }
  return values;
}

/** Load the settings of one stand from disk. */
export function load(path) {
  const values = readFlatYaml(path);
  return {
    journal: values.get('turnstile.journal') ?? 'sealed-memory',
    journalCipher: values.get('crypto.journal_cipher') ?? '',
    ticketSignature: values.get('crypto.ticket_signature') ?? '',
    keyFile: values.get('crypto.key_file') ?? '',
  };
}
