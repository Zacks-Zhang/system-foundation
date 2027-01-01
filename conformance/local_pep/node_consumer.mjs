import { readFileSync } from "node:fs";

const args = process.argv.slice(2);
if (args.length !== 4 || args[0] !== "--vectors" || args[2] !== "--sdk-entry") {
  throw new Error("usage: node_consumer.mjs --vectors <path> --sdk-entry <path>");
}
const document = JSON.parse(readFileSync(args[1], "utf8"));
const sdk = await import(args[3]);
if (typeof sdk.evaluateLocalPepDecision !== "function") {
  throw new Error("sdk entry does not export evaluateLocalPepDecision");
}
const results = document.vectors.map((vector) => {
  try {
    const projection = sdk.evaluateLocalPepDecision(vector.input);
    return { vector_id: vector.vector_id, accepted: true, error_code: null, projection };
  } catch (error) {
    if (error && typeof error.error_code === "string") {
      return { vector_id: vector.vector_id, accepted: false, error_code: String(error.error_code), projection: null };
    }
    throw error;
  }
});
process.stdout.write(`${JSON.stringify(results)}\n`);
