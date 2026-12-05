// S05 adapter placeholder. The oracle runner dispatches raw UTF-8 bytes directly through the Contract, Python and TypeScript package roots (fourteen cumulative operations through S05-04); this skeleton stays a non-callable route and must not become a second dispatcher or an alias.
export function invoke(rawBytes) {
  if (!(rawBytes instanceof Uint8Array)) {
    throw new TypeError("TypeScript Policy adapter accepts raw bytes only");
  }
  throw new Error("TypeScript Policy adapter is a placeholder; use the package-root dispatcher");
}
