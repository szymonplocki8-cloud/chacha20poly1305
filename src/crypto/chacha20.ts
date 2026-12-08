import { concatBytes, readUint32LE, writeUint32LE } from "./bytes";

const CONSTANTS = new Uint32Array([0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);

export type QuarterRoundState = { a: number; b: number; c: number; d: number };
export type ChaChaSnapshot = { round: number; phase: "column" | "diagonal"; state: Uint32Array };

function rotateLeft(value: number, amount: number): number {
  return ((value << amount) | (value >>> (32 - amount))) >>> 0;
}

export function quarterRound(state: Uint32Array, a: number, b: number, c: number, d: number): void {
  state[a] = (state[a] + state[b]) >>> 0;
  state[d] = rotateLeft(state[d] ^ state[a], 16);
  state[c] = (state[c] + state[d]) >>> 0;
  state[b] = rotateLeft(state[b] ^ state[c], 12);
  state[a] = (state[a] + state[b]) >>> 0;
  state[d] = rotateLeft(state[d] ^ state[a], 8);
  state[c] = (state[c] + state[d]) >>> 0;
  state[b] = rotateLeft(state[b] ^ state[c], 7);
}

export function initialState(key: Uint8Array, counter: number, nonce: Uint8Array): Uint32Array {
  if (key.length !== 32) throw new Error("ChaCha20 key must be exactly 32 bytes.");
  if (nonce.length !== 12) throw new Error("ChaCha20 nonce must be exactly 12 bytes.");
  if (!Number.isInteger(counter) || counter < 0 || counter > 0xffffffff) {
    throw new Error("ChaCha20 block counter must be a 32-bit unsigned integer.");
  }
  const state = new Uint32Array(16);
  state.set(CONSTANTS);
  for (let index = 0; index < 8; index++) state[4 + index] = readUint32LE(key, index * 4);
  state[12] = counter;
  for (let index = 0; index < 3; index++) state[13 + index] = readUint32LE(nonce, index * 4);
  return state;
}

export function chacha20Block(key: Uint8Array, counter: number, nonce: Uint8Array): Uint8Array {
  const initial = initialState(key, counter, nonce);
  const state = initial.slice();
  for (let round = 0; round < 10; round++) {
    quarterRound(state, 0, 4, 8, 12);
    quarterRound(state, 1, 5, 9, 13);
    quarterRound(state, 2, 6, 10, 14);
    quarterRound(state, 3, 7, 11, 15);
    quarterRound(state, 0, 5, 10, 15);
    quarterRound(state, 1, 6, 11, 12);
    quarterRound(state, 2, 7, 8, 13);
    quarterRound(state, 3, 4, 9, 14);
  }
  const output = new Uint8Array(64);
  for (let index = 0; index < 16; index++) writeUint32LE(output, index * 4, state[index] + initial[index]);
  return output;
}

export function chacha20Snapshots(key: Uint8Array, counter: number, nonce: Uint8Array): ChaChaSnapshot[] {
  const initial = initialState(key, counter, nonce);
  const state = initial.slice();
  const snapshots: ChaChaSnapshot[] = [{ round: 0, phase: "column", state: state.slice() }];
  for (let round = 1; round <= 20; round++) {
    if (round % 2 === 1) {
      quarterRound(state, 0, 4, 8, 12);
      quarterRound(state, 1, 5, 9, 13);
      quarterRound(state, 2, 6, 10, 14);
      quarterRound(state, 3, 7, 11, 15);
    } else {
      quarterRound(state, 0, 5, 10, 15);
      quarterRound(state, 1, 6, 11, 12);
      quarterRound(state, 2, 7, 8, 13);
      quarterRound(state, 3, 4, 9, 14);
    }
    snapshots.push({ round, phase: round % 2 === 1 ? "column" : "diagonal", state: state.slice() });
  }
  return snapshots;
}

export function chacha20Stream(key: Uint8Array, nonce: Uint8Array, length: number, initialCounter = 1): Uint8Array {
  const blocks: Uint8Array[] = [];
  let remaining = length;
  let counter = initialCounter;
  while (remaining > 0) {
    if (counter > 0xffffffff) throw new Error("ChaCha20 message exceeds the 32-bit block counter limit.");
    const block = chacha20Block(key, counter++, nonce);
    const used = Math.min(remaining, 64);
    blocks.push(block.slice(0, used));
    remaining -= used;
  }
  return concatBytes(...blocks);
}

export function xorBytes(left: Uint8Array, right: Uint8Array): Uint8Array {
  if (left.length !== right.length) throw new Error("XOR inputs must have equal length.");
  return Uint8Array.from(left, (byte, index) => byte ^ right[index]);
}

export function quarterRoundTrace(input: QuarterRoundState): QuarterRoundState[] {
  const state = Uint32Array.of(input.a, input.b, input.c, input.d);
  const trace = [stateSnapshot(state)];
  state[0] = (state[0] + state[1]) >>> 0;
  trace.push(stateSnapshot(state));
  state[3] = rotateLeft(state[3] ^ state[0], 16);
  trace.push(stateSnapshot(state));
  state[2] = (state[2] + state[3]) >>> 0;
  trace.push(stateSnapshot(state));
  state[1] = rotateLeft(state[1] ^ state[2], 12);
  trace.push(stateSnapshot(state));
  state[0] = (state[0] + state[1]) >>> 0;
  trace.push(stateSnapshot(state));
  state[3] = rotateLeft(state[3] ^ state[0], 8);
  trace.push(stateSnapshot(state));
  state[2] = (state[2] + state[3]) >>> 0;
  trace.push(stateSnapshot(state));
  state[1] = rotateLeft(state[1] ^ state[2], 7);
  trace.push(stateSnapshot(state));
  return trace;
}

function stateSnapshot(state: Uint32Array): QuarterRoundState {
  return { a: state[0], b: state[1], c: state[2], d: state[3] };
}
