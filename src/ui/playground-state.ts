export type PlaygroundState = {
  key: string;
  nonce: string;
  aad: string;
  aadMode: string;
  payload: string;
  mode: string;
  tag: string;
  operation: "encrypt" | "decrypt";
};

const STORAGE_KEY = "chacha20-playground-v1";

export function readPlaygroundState(): PlaygroundState | undefined {
  const stored = sessionStorage.getItem(STORAGE_KEY);
  if (!stored) return undefined;
  const value: unknown = JSON.parse(stored);
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Saved playground state is invalid.");
  const state = value as Record<string, unknown>;
  const readString = (key: string): string => {
    const field = state[key];
    if (typeof field !== "string") throw new Error("Saved playground state is incomplete; reload the playground.");
    return field;
  };
  return {
    key: readString("key"),
    nonce: readString("nonce"),
    aad: readString("aad"),
    aadMode: readString("aadMode"),
    payload: readString("payload"),
    mode: readString("mode"),
    tag: readString("tag"),
    operation: state.operation === "decrypt" ? "decrypt" : "encrypt",
  };
}

export function writePlaygroundState(state: PlaygroundState): void {
  sessionStorage.setItem(STORAGE_KEY, JSON.stringify(state));
}
