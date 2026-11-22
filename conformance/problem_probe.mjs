import { readFileSync } from "node:fs";

const args = process.argv.slice(2);
if (args.length !== 4 || args[0] !== "--vector" || args[2] !== "--sdk-entry") {
  throw new Error("usage: problem_probe.mjs --vector <path> --sdk-entry <path>");
}
const { mapError } = await import(args[3]);
const vectors = JSON.parse(readFileSync(args[1], "utf8")).vectors;
const results = vectors.map((vector) => {
  const result = { vector_id: vector.vector_id, accepted: false, error_code: null, response: null };
  try {
    result.response = mapError(vector.input);
    result.accepted = true;
  } catch (error) {
    if (error?.error_code !== undefined) result.error_code = error.error_code;
    else throw error;
  }
  return result;
});
process.stdout.write(`${JSON.stringify(results)}\n`);
