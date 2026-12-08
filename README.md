# ChaCha Lab

An interactive, browser-only playground and educational visualizer for **ChaCha20-Poly1305 AEAD**, implemented in strict TypeScript from RFC 8439. Explore encryption and authenticated decryption, flip bits to observe tamper detection, and step through the ARX state and Poly1305 accumulator.

**Live application:** [szymonplocki8-cloud.github.io/chacha20poly1305](https://szymonplocki8-cloud.github.io/chacha20poly1305/)

## A quick first try

1. Choose **Try the ready-made example**. It fills in a sample message, key, and one-time number, then locks the message.
2. Read the locked message and its tamper-check seal. A seal is a short check value that reveals whether the message or its extra check changed.
3. Choose **Change one bit in locked message** to see the seal reject tampered data. **How it works** explains the full algorithm and math.

In everyday terms: the **key** is the secret needed to lock and unlock; the **one-time number (nonce)** is a fresh number used with that key; the optional **extra check (AAD)** stays visible but is protected from changes. Keep the key private and never reuse a nonce with the same key.

## Features

- Encrypt and authenticate UTF-8, hexadecimal, or Base64 messages with optional AAD.
- Generate cryptographically random keys and nonces; increment the 96-bit nonce as a little-endian integer.
- Authenticate before returning plaintext; modified ciphertext, AAD, or tag fails closed.
- Inspect ciphertext, keystream, the one-time Poly1305 key, and the RFC test vector.
- Visualize the 4 × 4 ChaCha20 state, all 20 rounds, the quarter-round operations, Poly1305 clamping, padded message blocks, and accumulator values.
- Responsive dark/light UI. No cryptographic library and no remote runtime dependencies.

## Run locally

Requires Node.js 22 or later and npm.

```sh
npm install
npm run dev
```

Open the local URL printed by Vite. Validate and build the static site with:

```sh
npm test
npm run build
npm run preview
```

The generated site is in `dist/`. `index.html` is the playground and `math.html` is the visualizer. The visualizer reads playground inputs saved in the current browser tab's `sessionStorage`; reload the math page in the same tab to refresh its trace. The session values are not uploaded, but avoid entering production secrets.

## Cryptography notes

The implementation is split into `src/crypto/chacha20.ts`, `poly1305.ts`, and `aead.ts`. ChaCha20 uses unsigned 32-bit words and little-endian state serialization. Poly1305 clamps `r`, evaluates the polynomial with `BigInt` modulo `2^130 - 5`, and adds `s` modulo `2^128`. AEAD constructs the RFC-defined padded AAD/ciphertext message and its 64-bit little-endian lengths. Decryption compares all 16 tag bytes before deriving plaintext.

Run `npm test` for the ChaCha20 quarter-round and RFC 8439 §2.8.2 AEAD test vector, including a tampered-tag rejection check.

This project is for learning and experimentation, not a security-reviewed production cryptographic library. The playground keeps values local to the current tab, but browser memory, extensions, and the device itself are outside this project's security guarantees. Never reuse a nonce with the same key.

## Deployment

The GitHub Actions workflow at `.github/workflows/deploy.yml` runs tests and builds on pushes to `main`, then deploys `dist/` to GitHub Pages. In repository settings, enable **Pages → Build and deployment → GitHub Actions**. Vite's production base path is configured for this repository's Pages URL.

## License

MIT. See [LICENSE](./LICENSE).
