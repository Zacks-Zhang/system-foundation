export function invoke(rawBytes) {
  if (!(rawBytes instanceof Uint8Array)) {
    throw new TypeError("TypeScript Policy adapter accepts raw bytes only");
  }
  throw new Error("TypeScript Policy operations start in S05-02");
}
