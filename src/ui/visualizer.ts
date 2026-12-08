import { buildAuthMessage, encrypt } from "../crypto/aead";
import { bytesToHex, encodeUtf8, hexToBytes } from "../crypto/bytes";
import { chacha20Block, chacha20Snapshots, initialState, quarterRoundTrace } from "../crypto/chacha20";
import { poly1305, poly1305ClampMask, poly1305Prime } from "../crypto/poly1305";
import { errorTranslationKey, t } from "./i18n";
import { readPlaygroundState } from "./playground-state";

function get<T extends HTMLElement>(id: string): T {
  const element = document.getElementById(id);
  if (!element) throw new Error(`Missing required UI element: #${id}`);
  return element as T;
}

function modeBytes(value: string, mode: string): Uint8Array {
  if (mode === "hex") return hexToBytes(value);
  if (mode === "base64") {
    try { return Uint8Array.from(atob(value.trim()), (character) => character.charCodeAt(0)); }
    catch { throw new Error("The shared input is not valid Base64."); }
  }
  return encodeUtf8(value);
}

function wordHex(value: number): string {
  return `0x${value.toString(16).padStart(8, "0")}`;
}

function renderMatrix(target: HTMLElement, state: Uint32Array, original: Uint32Array): void {
  const roles = ["constant", "constant", "constant", "constant", ...Array(8).fill("key"), "counter", "nonce", "nonce", "nonce"];
  target.innerHTML = Array.from(state, (value, index) =>
    `<div class="matrix-word role-${roles[index]}"><span>${index.toString().padStart(2, "0")} · ${t(`matrix.${roles[index]}`)}</span><strong>${wordHex(value)}</strong>${value !== original[index] ? `<small>${t("matrix.initial")} ${wordHex(original[index])}</small>` : ""}</div>`,
  ).join("");
}

function bytesTable(bytes: Uint8Array): string {
  const chunks: string[] = [];
  for (let offset = 0; offset < bytes.length; offset += 16) {
    const block = bytes.slice(offset, offset + 16);
    chunks.push(`<div class="math-byte-row"><span>${offset.toString(16).padStart(4, "0")}</span><code>${bytesToHex(block).match(/.{1,2}/g)?.join(" ") ?? ""}</code></div>`);
  }
  return chunks.join("") || `<p class="muted">${t("math.noBytes")}</p>`;
}

function formatBigInt(value: bigint): string {
  return `0x${value.toString(16)}`;
}

export function initVisualizer(): void {
  const message = get<HTMLElement>("math-status");
  try {
    const saved = readPlaygroundState();
    if (!saved) throw new Error("Enter or load inputs in the playground first, then open this view in the same tab.");
    const key = hexToBytes(saved.key);
    const nonce = hexToBytes(saved.nonce);
    const messageBytes = modeBytes(saved.payload, saved.mode);
    const aad = modeBytes(saved.aad, saved.aadMode);
    const firstState = initialState(key, 1, nonce);
    const snapshots = chacha20Snapshots(key, 1, nonce);
    const stepper = get<HTMLInputElement>("round-step");
    const roundLabel = get<HTMLElement>("round-label");
    const matrix = get<HTMLElement>("state-matrix");
    stepper.max = "20";

    const updateRound = (): void => {
      const round = Number(stepper.value);
      roundLabel.textContent = round === 0
        ? t("round.initial")
        : t(snapshots[round].phase === "column" ? "round.column" : "round.diagonal", { round });
      renderMatrix(matrix, snapshots[round].state, firstState);
      get<HTMLElement>("round-description").textContent = round === 0
        ? t("round.description.initial")
        : t("round.description.other");
      if (round === 20) {
        const output = chacha20Block(key, 1, nonce);
        get<HTMLElement>("block-output").innerHTML = bytesTable(output);
      } else {
        get<HTMLElement>("block-output").innerHTML = `<p class="muted">${t("math.blockEmpty")}</p>`;
      }
    };
    stepper.addEventListener("input", updateRound);
    updateRound();

    const trace = quarterRoundTrace({ a: 0x11111111, b: 0x01020304, c: 0x9b8d6f43, d: 0x01234567 });
    const quarterStep = get<HTMLInputElement>("quarter-step");
    quarterStep.max = String(trace.length - 1);
    const updateQuarter = (): void => {
      const index = Number(quarterStep.value);
      const values = trace[index];
      get<HTMLElement>("quarter-step-label").textContent = t([
        "quarter.original",
        "quarter.addA1",
        "quarter.rotateD16",
        "quarter.addC1",
        "quarter.rotateB12",
        "quarter.addA2",
        "quarter.rotateD8",
        "quarter.addC2",
        "quarter.rotateB7",
      ][index]);
      get<HTMLElement>("quarter-values").innerHTML = Object.entries(values).map(([name, value]) =>
        `<div class="quarter-value"><span>${name}</span><strong>${wordHex(value)}</strong><code>${value.toString(2).padStart(32, "0")}</code></div>`,
      ).join("");
    };
    quarterStep.addEventListener("input", updateQuarter);
    updateQuarter();

    const ciphertext = saved.operation === "encrypt"
      ? encrypt(key, nonce, messageBytes, aad).ciphertext
      : messageBytes;
    const authMessage = buildAuthMessage(aad, ciphertext);
    const oneTimeKey = chacha20Block(key, 0, nonce).slice(0, 32);
    const polyResult = poly1305(authMessage, oneTimeKey);
    get<HTMLElement>("poly-r").textContent = bytesToHex(oneTimeKey.slice(0, 16));
    get<HTMLElement>("poly-s").textContent = bytesToHex(oneTimeKey.slice(16));
    get<HTMLElement>("poly-r-clamped").textContent = bytesToHex(polyResult.r);
    get<HTMLElement>("clamp-mask").textContent = formatBigInt(poly1305ClampMask());
    get<HTMLElement>("poly-prime").textContent = formatBigInt(poly1305Prime());
    get<HTMLElement>("auth-message").innerHTML = bytesTable(authMessage);
    const renderPolyBlocks = (): void => {
      get<HTMLElement>("poly-blocks").innerHTML = polyResult.steps.map((step, index) =>
        `<div class="poly-step"><span>${t("math.block", { number: index + 1 })}</span><code>n = ${formatBigInt(step.block)}</code><code>Acc = ${formatBigInt(step.accumulator)}</code></div>`,
      ).join("") || `<p class="muted">${t("math.emptyPoly")}</p>`;
    };
    renderPolyBlocks();
    get<HTMLElement>("poly-tag").textContent = bytesToHex(polyResult.tag);
    const tagMatches = saved.operation !== "decrypt" || bytesToHex(hexToBytes(saved.tag)) === bytesToHex(polyResult.tag);
    const updateMathStatus = (): void => {
      message.textContent = saved.operation === "decrypt"
        ? t("math.status.unlock", {
            messageBytes: messageBytes.length,
            aadBytes: aad.length,
            seal: t(tagMatches ? "math.status.matches" : "math.status.mismatch"),
            auth: t(tagMatches ? "math.status.passed" : "math.status.failed"),
          })
        : t("math.status.readyLock", { messageBytes: messageBytes.length, aadBytes: aad.length });
      message.classList.toggle("error", saved.operation === "decrypt" && !tagMatches);
    };
    updateMathStatus();
    document.addEventListener("languagechange", () => {
      updateRound();
      updateQuarter();
      renderPolyBlocks();
      updateMathStatus();
    });
  } catch (error) {
    const key = error instanceof Error ? errorTranslationKey(error.message) : undefined;
    message.textContent = t(key ?? "math.status.error");
    message.classList.add("error");
  }
}
