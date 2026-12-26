/**
 * Sealing of admission records.
 *
 * Nothing outside this module names the cipher. Lane journals are handed a
 * sealer by src/lane.js and never see which one they got.
 */

import { webcrypto } from 'node:crypto';

const NONCE_BYTES = 12;

/** Build a sealer over one 32 byte secret. */
export async function newSealer(secret) {
  const key = await webcrypto.subtle.importKey('raw', secret, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']); //@PS js2-l1-aesgcm|AES-256-GCM|1|algorithm|admission record AEAD, through Web Crypto

  return {
    async seal(plaintext, associated) {
      const iv = webcrypto.getRandomValues(new Uint8Array(NONCE_BYTES));
      const sealed = await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: associated }, key, plaintext);
      return Buffer.concat([iv, Buffer.from(sealed)]);
    },
    async open(wire, associated) {
      const iv = wire.subarray(0, NONCE_BYTES);
      const opened = await webcrypto.subtle.decrypt(
        { name: 'AES-GCM', iv, additionalData: associated },
        key,
        wire.subarray(NONCE_BYTES),
      );
      return Buffer.from(opened);
    },
  };
}
