import { decrypt, encrypt } from "../crypto/aead";
import { bytesToHex, decodeBase64, decodeUtf8, encodeBase64, encodeUtf8, hexToBytes } from "../crypto/bytes";
import { RFC8439_VECTOR } from "../crypto/vectors";
import { errorTranslationKey, t } from "./i18n";
import { readPlaygroundState, writePlaygroundState, type PlaygroundState } from "./playground-state";

type InputMode = "text" | "hex" | "base64";
let activeOperation: "encrypt" | "decrypt" = "encrypt";

function required<T extends HTMLElement>(id: string): T {
  const element = document.getElementById(id);
  if (!element) throw new Error(`Missing required UI element: #${id}`);
  return element as T;
}

function readBytes(value: string, mode: InputMode): Uint8Array {
  if (mode === "hex") return hexToBytes(value);
  if (mode === "base64") return decodeBase64(value);
  return encodeUtf8(value);
}

function displayBytes(value: Uint8Array, mode: InputMode): string {
  if (mode === "base64") return encodeBase64(value);
  if (mode === "text") {
    try { return decodeUtf8(value); } catch { return bytesToHex(value); }
  }
  return bytesToHex(value);
}

function renderDump(target: HTMLElement, bytes: Uint8Array): void {
  target.dataset.copyValue = bytesToHex(bytes);
  if (bytes.length === 0) {
    target.innerHTML = '<p class="empty-state">No bytes to display.</p>';
    return;
  }
  const rows: string[] = [];
  for (let offset = 0; offset < bytes.length; offset += 16) {
    const row = bytes.slice(offset, offset + 16);
    const hex = Array.from(row, (byte) => byte.toString(16).padStart(2, "0")).join(" ").padEnd(47, " ");
    const ascii = Array.from(row, (byte) => byte >= 32 && byte <= 126 ? String.fromCharCode(byte) : ".").join("");
    rows.push(`<div class="dump-row"><span class="dump-offset">${offset.toString(16).padStart(4, "0")}</span><code>${hex}</code><span class="dump-ascii">${ascii}</span></div>`);
  }
  target.innerHTML = rows.join("");
}

function savePlaygroundState(): void {
  const state: PlaygroundState = {
    key: required<HTMLInputElement>("key").value,
    nonce: required<HTMLInputElement>("nonce").value,
    aad: required<HTMLTextAreaElement>("aad").value,
    aadMode: required<HTMLSelectElement>("aad-mode").value,
    payload: required<HTMLTextAreaElement>("payload").value,
    mode: required<HTMLSelectElement>("input-mode").value,
    tag: required<HTMLInputElement>("tag").value,
    operation: activeOperation,
  };
  writePlaygroundState(state);
}

function loadPlaygroundState(): PlaygroundState | undefined {
  const state = readPlaygroundState();
  if (!state) return undefined;
  const fields: Array<[string, keyof PlaygroundState]> = [
    ["key", "key"], ["nonce", "nonce"], ["aad", "aad"], ["aad-mode", "aadMode"],
    ["payload", "payload"], ["input-mode", "mode"], ["tag", "tag"],
  ];
  for (const [id, key] of fields) {
    const element = document.getElementById(id);
    if (element) (element as HTMLInputElement).value = state[key];
  }
  return state;
}

export function initPlayground(): void {
  const savedState = loadPlaygroundState();
  activeOperation = savedState?.operation ?? "encrypt";
  const status = required<HTMLElement>("status");
  const resultCipher = required<HTMLElement>("result-cipher");
  const resultCipherDump = required<HTMLElement>("result-cipher-dump");
  const resultTag = required<HTMLElement>("result-tag");
  const resultKeystream = required<HTMLElement>("result-keystream");
  const resultPolyKey = required<HTMLElement>("result-polykey");
  const inputMode = required<HTMLSelectElement>("input-mode");
  const payload = required<HTMLTextAreaElement>("payload");
  const modeButtons = Array.from(document.querySelectorAll<HTMLButtonElement>("[data-operation]"));
  let lastAnnouncement: { key: string; error: boolean; values: Record<string, string | number> } | undefined;
  let lastCiphertext: Uint8Array | undefined;
  let lastResultOperation: "encrypt" | "decrypt" | undefined;
  let hasResult = false;
  resultCipher.removeAttribute("data-i18n");

  const announce = (key: string, error = false, values: Record<string, string | number> = {}): void => {
    lastAnnouncement = { key, error, values };
    status.textContent = t(key, values);
    status.classList.toggle("error", error);
    status.classList.toggle("success", !error);
  };

  const announceError = (error: unknown, fallbackKey: string): void => {
    const key = error instanceof Error ? errorTranslationKey(error.message) : undefined;
    announce(key ?? fallbackKey, true);
  };

  const updateOperationUI = (): void => {
    for (const button of modeButtons) button.setAttribute("aria-pressed", String(button.dataset.operation === activeOperation));
    required<HTMLElement>("payload-label").textContent = t(activeOperation === "encrypt" ? "field.payloadLock" : "field.payloadUnlock");
    payload.placeholder = t(activeOperation === "encrypt" ? "field.payloadPlaceholderLock" : "field.payloadPlaceholderUnlock");
    required<HTMLButtonElement>("run").innerHTML = `<span>${t(activeOperation === "encrypt" ? "action.lock" : "action.unlock")}</span> <span>→</span>`;
    required<HTMLElement>("input-mode-note").textContent = t("field.inputModeNote");
  };

  const run = (): void => {
    try {
      const key = hexToBytes(required<HTMLInputElement>("key").value);
      const nonce = hexToBytes(required<HTMLInputElement>("nonce").value);
      const aad = readBytes(required<HTMLTextAreaElement>("aad").value, required<HTMLSelectElement>("aad-mode").value as InputMode);
      const input = readBytes(payload.value, inputMode.value as InputMode);
      if (activeOperation === "encrypt") {
        const result = encrypt(key, nonce, input, aad);
        hasResult = true;
        lastResultOperation = "encrypt";
        lastCiphertext = result.ciphertext;
        required<HTMLElement>("result-kind-label").textContent = t("result.locked");
        resultCipher.textContent = displayBytes(result.ciphertext, inputMode.value as InputMode);
        renderDump(resultCipherDump, result.ciphertext);
        resultTag.textContent = bytesToHex(result.tag);
        renderDump(resultKeystream, result.keystream);
        renderDump(resultPolyKey, result.polyKey);
        required<HTMLInputElement>("tag").value = bytesToHex(result.tag);
        announce("status.locked", false, { count: input.length });
      } else {
        const tag = hexToBytes(required<HTMLInputElement>("tag").value);
        const plaintext = decrypt(key, nonce, input, tag, aad);
        hasResult = true;
        lastResultOperation = "decrypt";
        required<HTMLElement>("result-kind-label").textContent = t("result.unlocked");
        resultCipher.textContent = displayBytes(plaintext, inputMode.value as InputMode);
        renderDump(resultCipherDump, input);
        resultTag.textContent = bytesToHex(tag);
        announce("status.unlocked", false, { count: plaintext.length });
      }
      savePlaygroundState();
    } catch (error) {
      announceError(error, "status.genericError");
    }
  };

  for (const button of modeButtons) {
    button.addEventListener("click", () => {
      activeOperation = button.dataset.operation === "decrypt" ? "decrypt" : "encrypt";
      updateOperationUI();
      savePlaygroundState();
      announce(activeOperation === "encrypt" ? "status.readyLock" : "status.readyUnlock");
    });
  }
  updateOperationUI();
  document.addEventListener("languagechange", () => {
    updateOperationUI();
    if (!hasResult) resultCipher.textContent = t("result.emptyOutput");
    if (lastResultOperation) {
      required<HTMLElement>("result-kind-label").textContent = t(lastResultOperation === "encrypt" ? "result.locked" : "result.unlocked");
    }
    if (lastAnnouncement) announce(lastAnnouncement.key, lastAnnouncement.error, lastAnnouncement.values);
  });

  required<HTMLButtonElement>("run").addEventListener("click", run);
  required<HTMLSelectElement>("aad-mode").addEventListener("change", savePlaygroundState);
  for (const element of document.querySelectorAll<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>("#key, #nonce, #aad, #aad-mode, #payload, #input-mode, #tag")) {
    element.addEventListener("input", savePlaygroundState);
  }
  inputMode.addEventListener("change", () => {
    required<HTMLElement>("input-mode-note").textContent = t("field.inputModeNote");
  });

  required<HTMLButtonElement>("generate-key").addEventListener("click", () => {
    required<HTMLInputElement>("key").value = bytesToHex(crypto.getRandomValues(new Uint8Array(32)));
    savePlaygroundState();
  });
  required<HTMLButtonElement>("generate-nonce").addEventListener("click", () => {
    required<HTMLInputElement>("nonce").value = bytesToHex(crypto.getRandomValues(new Uint8Array(12)));
    savePlaygroundState();
  });
  required<HTMLButtonElement>("increment-nonce").addEventListener("click", () => {
    try {
      const nonce = hexToBytes(required<HTMLInputElement>("nonce").value);
      if (nonce.length !== 12) throw new Error("Nonce must be exactly 12 bytes.");
      let index = 0;
      while (index < nonce.length && nonce[index] === 0xff) nonce[index++] = 0;
      if (index === nonce.length) throw new Error("Nonce counter overflow.");
      nonce[index]++;
      required<HTMLInputElement>("nonce").value = bytesToHex(nonce);
      savePlaygroundState();
    } catch (error) {
      announceError(error, "status.incrementError");
    }
  });
  required<HTMLButtonElement>("load-vector").addEventListener("click", () => {
    required<HTMLInputElement>("key").value = RFC8439_VECTOR.key;
    required<HTMLInputElement>("nonce").value = RFC8439_VECTOR.nonce;
    required<HTMLTextAreaElement>("aad").value = RFC8439_VECTOR.aad;
    required<HTMLSelectElement>("aad-mode").value = "hex";
    required<HTMLTextAreaElement>("payload").value = RFC8439_VECTOR.plaintext;
    required<HTMLSelectElement>("input-mode").value = "text";
    for (const candidate of modeButtons) candidate.setAttribute("aria-pressed", String(candidate.dataset.operation === "encrypt"));
    activeOperation = "encrypt";
    updateOperationUI();
    savePlaygroundState();
    run();
  });
  required<HTMLButtonElement>("flip-cipher").addEventListener("click", () => {
    try {
      let source: Uint8Array;
      if (activeOperation === "encrypt") {
        const key = hexToBytes(required<HTMLInputElement>("key").value);
        const nonce = hexToBytes(required<HTMLInputElement>("nonce").value);
        const aad = readBytes(required<HTMLTextAreaElement>("aad").value, required<HTMLSelectElement>("aad-mode").value as InputMode);
        const plaintext = readBytes(payload.value, inputMode.value as InputMode);
        source = (lastCiphertext ?? encrypt(key, nonce, plaintext, aad).ciphertext).slice();
      } else {
        source = readBytes(payload.value, inputMode.value as InputMode);
      }
      if (!source.length) throw new Error("Encrypt a non-empty message first.");
      source[0] ^= 1;
      inputMode.value = "hex";
      payload.value = bytesToHex(source);
      modeButtons.find((button) => button.dataset.operation === "decrypt")?.click();
      savePlaygroundState();
      run();
    } catch (error) {
      announceError(error, "status.cipherError");
    }
  });
  required<HTMLButtonElement>("flip-aad").addEventListener("click", () => {
    try {
      let ciphertext: Uint8Array | undefined;
      const currentAad = required<HTMLTextAreaElement>("aad").value;
      const aadMode = required<HTMLSelectElement>("aad-mode");
      const oldAad = readBytes(currentAad, aadMode.value as InputMode);
      const aad = oldAad.slice();
      if (!aad.length) throw new Error("Enter or load AAD before flipping a bit.");
      if (activeOperation === "encrypt") {
        const tag = hexToBytes(required<HTMLInputElement>("tag").value);
        if (tag.length !== 16) throw new Error("Encrypt a message first so there is a tag to verify.");
        const key = hexToBytes(required<HTMLInputElement>("key").value);
        const nonce = hexToBytes(required<HTMLInputElement>("nonce").value);
        const plaintext = readBytes(payload.value, inputMode.value as InputMode);
        ciphertext = (lastCiphertext ?? encrypt(key, nonce, plaintext, oldAad).ciphertext).slice();
      }
      aad[0] ^= 1;
      required<HTMLTextAreaElement>("aad").value = bytesToHex(aad);
      aadMode.value = "hex";
      if (ciphertext) {
        inputMode.value = "hex";
        payload.value = bytesToHex(ciphertext);
        modeButtons.find((button) => button.dataset.operation === "decrypt")?.click();
      }
      savePlaygroundState();
      if (activeOperation === "decrypt") run();
    } catch (error) {
      announceError(error, "status.aadError");
    }
  });
  for (const button of document.querySelectorAll<HTMLButtonElement>("[data-copy]")) {
    button.addEventListener("click", async () => {
      const target = document.getElementById(button.dataset.copy ?? "");
      if (!target) return;
      try {
        await navigator.clipboard.writeText(
          target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement
            ? target.value
            : target.dataset.copyValue ?? target.textContent ?? "",
        );
        announce("status.copied");
      } catch {
        announce("status.clipboardDenied", true);
      }
    });
  }
  if (required<HTMLInputElement>("key").value) announce("status.restored");
}
