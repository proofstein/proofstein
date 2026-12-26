/**
 * Lane journals.
 *
 * Journals are resolved by the name in the config file, so adding one does not
 * mean touching the entry point.
 */

import { newSealer } from './sealing.js';

/** A journal that seals every admission before it is kept. */
export class SealedJournal {
  #sealer;
  #entries = new Map();

  constructor(sealer) {
    this.#sealer = sealer;
  }

  async record(name, admission) {
    const sealed = await this.#sealer.seal(admission, Buffer.from(name)); //@PS js2-l3-wrapper|AES-256-GCM|3|algorithm|AEAD reached only through the journal table; its helper is in src/sealing.js
    this.#entries.set(name, sealed);
    return sealed;
  }

  async read(name) {
    const sealed = this.#entries.get(name);
    return sealed && this.#sealer.open(sealed, Buffer.from(name));
  }
}

/** Journal names as they appear in config/turnstile.yaml. */
const JOURNALS = {
  'sealed-memory': async (secret) => new SealedJournal(await newSealer(secret)),
  'sealed-spool': async (secret) => new SealedJournal(await newSealer(secret)),
};

/** Resolve a journal by config name. */
export async function openJournal(name, secret) {
  const factory = JOURNALS[name];
  if (!factory) {
    throw new Error(`lane: unknown journal ${name}`);
  }
  return factory(secret); //@PS +js2-l3-wrapper
}
