import { fromBigIntLE, toBigIntLE } from "./bytes";

const PRIME = (1n << 130n) - 5n;
const MASK_128 = (1n << 128n) - 1n;
const CLAMP = 0x0ffffffc0ffffffc0ffffffc0fffffffn;

export type Poly1305Step = { block: bigint; accumulator: bigint };

export function clampPoly1305R(rBytes: Uint8Array): Uint8Array {
  if (rBytes.length !== 16) throw new Error("Poly1305 r must be exactly 16 bytes.");
  return fromBigIntLE(toBigIntLE(rBytes) & CLAMP, 16);
}

export function poly1305(message: Uint8Array, oneTimeKey: Uint8Array): { tag: Uint8Array; steps: Poly1305Step[]; r: Uint8Array } {
  if (oneTimeKey.length !== 32) throw new Error("Poly1305 one-time key must be exactly 32 bytes.");
  const r = clampPoly1305R(oneTimeKey.slice(0, 16));
  const rValue = toBigIntLE(r);
  const s = toBigIntLE(oneTimeKey.slice(16));
  let accumulator = 0n;
  const steps: Poly1305Step[] = [];

  for (let offset = 0; offset < message.length; offset += 16) {
    const chunk = message.slice(offset, offset + 16);
    const block = toBigIntLE(chunk) + (1n << BigInt(chunk.length * 8));
    accumulator = ((accumulator + block) * rValue) % PRIME;
    steps.push({ block, accumulator });
  }
  return { tag: fromBigIntLE((accumulator + s) & MASK_128, 16), steps, r };
}

export function poly1305Prime(): bigint {
  return PRIME;
}

export function poly1305ClampMask(): bigint {
  return CLAMP;
}
