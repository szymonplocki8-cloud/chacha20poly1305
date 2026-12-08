import { describe, expect, it } from "vitest";
import { decrypt, encrypt } from "../src/crypto/aead";
import { encodeUtf8, hexToBytes } from "../src/crypto/bytes";
import { initialState, quarterRound } from "../src/crypto/chacha20";
import { RFC8439_QUARTER_ROUND, RFC8439_VECTOR } from "../src/crypto/vectors";

describe("RFC 8439", () => {
  it("matches the quarter-round vector", () => {
    const state = Uint32Array.from(RFC8439_QUARTER_ROUND.input);
    quarterRound(state, 0, 1, 2, 3);
    expect(Array.from(state)).toEqual(RFC8439_QUARTER_ROUND.output);
  });

  it("matches the AEAD encryption vector", () => {
    const result = encrypt(
      hexToBytes(RFC8439_VECTOR.key),
      hexToBytes(RFC8439_VECTOR.nonce),
      encodeUtf8(RFC8439_VECTOR.plaintext),
      hexToBytes(RFC8439_VECTOR.aad),
    );
    expect(result.ciphertext).toEqual(hexToBytes(RFC8439_VECTOR.ciphertext));
    expect(result.tag).toEqual(hexToBytes(RFC8439_VECTOR.tag));
  });

  it("verifies before decrypting and rejects a modified tag", () => {
    const key = hexToBytes(RFC8439_VECTOR.key);
    const nonce = hexToBytes(RFC8439_VECTOR.nonce);
    const aad = hexToBytes(RFC8439_VECTOR.aad);
    const ciphertext = hexToBytes(RFC8439_VECTOR.ciphertext);
    const tag = hexToBytes(RFC8439_VECTOR.tag);
    expect(decrypt(key, nonce, ciphertext, tag, aad)).toEqual(encodeUtf8(RFC8439_VECTOR.plaintext));
    tag[0] ^= 1;
    expect(() => decrypt(key, nonce, ciphertext, tag, aad)).toThrow("Authentication Failed: Tag Mismatch");
  });

  it("rejects a modified ciphertext or AAD before releasing plaintext", () => {
    const key = hexToBytes(RFC8439_VECTOR.key);
    const nonce = hexToBytes(RFC8439_VECTOR.nonce);
    const aad = hexToBytes(RFC8439_VECTOR.aad);
    const ciphertext = hexToBytes(RFC8439_VECTOR.ciphertext);
    const tag = hexToBytes(RFC8439_VECTOR.tag);
    ciphertext[0] ^= 1;
    expect(() => decrypt(key, nonce, ciphertext, tag, aad)).toThrow("Authentication Failed: Tag Mismatch");
    ciphertext[0] ^= 1;
    aad[0] ^= 1;
    expect(() => decrypt(key, nonce, ciphertext, tag, aad)).toThrow("Authentication Failed: Tag Mismatch");
  });

  it("lays out the initial state using little-endian words", () => {
    const state = initialState(hexToBytes(RFC8439_VECTOR.key), 1, hexToBytes(RFC8439_VECTOR.nonce));
    expect(Array.from(state.slice(0, 4))).toEqual([0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
    expect(state[12]).toBe(1);
    expect(state[13]).toBe(7);
    expect(state[14]).toBe(0x43424140);
  });
});
