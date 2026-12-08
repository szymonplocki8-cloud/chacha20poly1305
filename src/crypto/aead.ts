import { chacha20Block, chacha20Stream, xorBytes } from "./chacha20";
import { concatBytes, fromBigIntLE, toBigIntLE } from "./bytes";
import { poly1305 } from "./poly1305";

export type AeadResult = {
  ciphertext: Uint8Array;
  tag: Uint8Array;
  keystream: Uint8Array;
  polyKey: Uint8Array;
  clampedR: Uint8Array;
  authMessage: Uint8Array;
  polySteps: ReturnType<typeof poly1305>["steps"];
};

function pad16(value: Uint8Array): Uint8Array {
  const padding = (16 - (value.length % 16)) % 16;
  return new Uint8Array(padding);
}

function encodeLength(length: number): Uint8Array {
  if (!Number.isSafeInteger(length) || length < 0) throw new Error("Invalid AEAD input length.");
  return fromBigIntLE(BigInt(length), 8);
}

export function buildAuthMessage(aad: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  return concatBytes(
    aad, pad16(aad),
    ciphertext, pad16(ciphertext),
    encodeLength(aad.length), encodeLength(ciphertext.length),
  );
}

export function encrypt(key: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array, aad: Uint8Array = new Uint8Array()): AeadResult {
  if (key.length !== 32) throw new Error("Key must be exactly 32 bytes (64 hex characters).");
  if (nonce.length !== 12) throw new Error("Nonce must be exactly 12 bytes (24 hex characters).");
  const keystream = chacha20Stream(key, nonce, plaintext.length);
  const ciphertext = xorBytes(plaintext, keystream);
  const polyKey = chacha20Block(key, 0, nonce).slice(0, 32);
  const authMessage = buildAuthMessage(aad, ciphertext);
  const result = poly1305(authMessage, polyKey);
  return { ciphertext, tag: result.tag, keystream, polyKey, clampedR: result.r, authMessage, polySteps: result.steps };
}

export function decrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  tag: Uint8Array,
  aad: Uint8Array = new Uint8Array(),
): Uint8Array {
  if (tag.length !== 16) throw new Error("Authentication tag must be exactly 16 bytes (32 hex characters).");
  const polyKey = chacha20Block(key, 0, nonce).slice(0, 32);
  const authMessage = buildAuthMessage(aad, ciphertext);
  const computed = poly1305(authMessage, polyKey).tag;
  let difference = 0;
  for (let index = 0; index < 16; index++) difference |= computed[index] ^ tag[index];
  if (difference !== 0) throw new Error("Authentication Failed: Tag Mismatch");
  return xorBytes(ciphertext, chacha20Stream(key, nonce, ciphertext.length));
}

export function readAeadLength(bytes: Uint8Array): bigint {
  return toBigIntLE(bytes);
}
