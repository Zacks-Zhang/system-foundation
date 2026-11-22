#!/usr/bin/env node

import { createHash } from "node:crypto";
import { mkdir, readFile, readdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const DEFAULT_CATALOG = fileURLToPath(
  new URL("../../../contract/generated/catalog.json", import.meta.url),
);
const DEFAULT_OUTPUT = fileURLToPath(new URL("../src/_generated/", import.meta.url));
const OUTPUT_FILE = "index.ts";
const SCHEMA_EXPORTS = [
  {
    title: "RegistrationFacts",
    constant: "registrationFactsSchema",
    type: "RegistrationFacts",
  },
  {
    title: "WorkloadRegistrationDescriptorPreimage",
    constant: "descriptorPreimageSchema",
    type: "WorkloadRegistrationDescriptorPreimage",
  },
  {
    title: "WorkloadRegistrationDescriptor",
    constant: "descriptorSchema",
    type: "WorkloadRegistrationDescriptor",
  },
  {
    title: "Problem",
    constant: "problemSchema",
    type: "ProblemDetails",
  },
];

function parseArguments(argv) {
  const options = { catalog: DEFAULT_CATALOG, out: DEFAULT_OUTPUT, check: false };
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (argument === "--check") {
      options.check = true;
    } else if (argument === "--catalog" || argument === "--out") {
      const value = argv[index + 1];
      if (value === undefined || value.startsWith("--")) {
        throw new Error(`${argument} requires a path`);
      }
      options[argument === "--catalog" ? "catalog" : "out"] = path.resolve(value);
      index += 1;
    } else {
      throw new Error(`unknown argument: ${argument}`);
    }
  }
  return options;
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function requireObject(value, label) {
  if (!isObject(value)) {
    throw new Error(`${label} must be an object`);
  }
  return value;
}

function parseJson(bytes, label) {
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return JSON.parse(text);
  } catch (error) {
    throw new Error(`${label} is not valid UTF-8 JSON`, { cause: error });
  }
}

function sha256(bytes) {
  return `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
}

function jsonLiteral(value) {
  if (
    value === null ||
    typeof value === "string" ||
    typeof value === "boolean" ||
    (typeof value === "number" && Number.isFinite(value))
  ) {
    return JSON.stringify(value);
  }
  throw new Error("schema literal is not a JSON scalar");
}

function union(types) {
  const unique = [...new Set(types)];
  if (unique.length === 0) {
    throw new Error("schema union must not be empty");
  }
  return unique.join(" | ");
}

function typeFromSchema(schema) {
  requireObject(schema, "type schema");
  if (Object.hasOwn(schema, "const")) {
    return jsonLiteral(schema.const);
  }
  if (Object.hasOwn(schema, "enum")) {
    if (!Array.isArray(schema.enum)) {
      throw new Error("schema enum must be an array");
    }
    return union(schema.enum.map(jsonLiteral));
  }
  if (Object.hasOwn(schema, "anyOf")) {
    if (!Array.isArray(schema.anyOf)) {
      throw new Error("schema anyOf must be an array");
    }
    return union(schema.anyOf.map(typeFromSchema));
  }
  if (Array.isArray(schema.type)) {
    return union(schema.type.map((type) => typeFromSchema({ ...schema, type })));
  }
  switch (schema.type) {
    case "string":
      return "string";
    case "number":
    case "integer":
      return "number";
    case "boolean":
      return "boolean";
    case "null":
      return "null";
    case "array": {
      if (!isObject(schema.items)) {
        throw new Error("array items schema is required for generated types");
      }
      return `ReadonlyArray<${typeFromSchema(schema.items)}>`;
    }
    case "object": {
      if (schema.additionalProperties !== false) {
        throw new Error("generated object types require additionalProperties: false");
      }
      const properties = requireObject(schema.properties ?? {}, "object properties");
      if (!Array.isArray(schema.required) || !schema.required.every((item) => typeof item === "string")) {
        throw new Error("object required must be a string array");
      }
      const required = new Set(schema.required);
      for (const name of required) {
        if (!Object.hasOwn(properties, name)) {
          throw new Error(`required property has no schema: ${name}`);
        }
      }
      const members = Object.entries(properties).map(([name, propertySchema]) => {
        const optional = required.has(name) ? "" : "?";
        return `  readonly ${JSON.stringify(name)}${optional}: ${typeFromSchema(propertySchema)};`;
      });
      return `{\n${members.join("\n")}\n}`;
    }
    default:
      throw new Error(`unsupported schema type: ${String(schema.type)}`);
  }
}

async function loadInputs(catalogPath) {
  const catalogBytes = await readFile(catalogPath);
  const catalog = requireObject(parseJson(catalogBytes, catalogPath), "catalog");
  if (typeof catalog.catalog_digest !== "string" || !Array.isArray(catalog.artifacts)) {
    throw new Error("catalog requires catalog_digest and artifacts");
  }
  const schemaArtifacts = catalog.artifacts.filter(
    (artifact) => isObject(artifact) && artifact.kind === "json-schema",
  );
  if (schemaArtifacts.length !== SCHEMA_EXPORTS.length) {
    throw new Error(`expected ${SCHEMA_EXPORTS.length} JSON Schema artifacts, got ${schemaArtifacts.length}`);
  }

  const schemasByTitle = new Map();
  for (const artifact of schemaArtifacts) {
    if (typeof artifact.path !== "string" || typeof artifact.sha256 !== "string") {
      throw new Error("schema artifact requires path and sha256");
    }
    const schemaPath = path.resolve(path.dirname(catalogPath), artifact.path);
    const relativePath = path.relative(path.dirname(catalogPath), schemaPath);
    if (relativePath.startsWith("..") || path.isAbsolute(relativePath)) {
      throw new Error(`schema artifact escapes catalog directory: ${artifact.path}`);
    }
    const schemaBytes = await readFile(schemaPath);
    const actualDigest = sha256(schemaBytes);
    if (actualDigest !== artifact.sha256) {
      throw new Error(`schema digest mismatch: ${artifact.path}`);
    }
    const schema = requireObject(parseJson(schemaBytes, schemaPath), artifact.path);
    if (schema["x-catalog-digest"] !== catalog.catalog_digest) {
      throw new Error(`x-catalog-digest mismatch: ${artifact.path}`);
    }
    if (typeof schema.title !== "string" || schemasByTitle.has(schema.title)) {
      throw new Error(`missing or duplicate schema title: ${String(schema.title)}`);
    }
    schemasByTitle.set(schema.title, {
      schema,
      source: { path: artifact.path, sha256: actualDigest },
    });
  }

  const ordered = SCHEMA_EXPORTS.map((specification) => {
    const input = schemasByTitle.get(specification.title);
    if (input === undefined) {
      throw new Error(`catalog schema not found: ${specification.title}`);
    }
    return { ...specification, ...input };
  });
  return { catalog, catalogSha256: sha256(catalogBytes), schemas: ordered };
}

function render(inputs) {
  const sourceDigests = {
    catalog: { path: "catalog.json", sha256: inputs.catalogSha256 },
    catalogDigest: inputs.catalog.catalog_digest,
    schemas: inputs.schemas.map(({ source }) => source),
  };
  const sections = [
    "// Generated from the FC-01A catalog and its referenced schemas. Do not edit.",
    `export const generatedCatalog = ${JSON.stringify(inputs.catalog, null, 2)} as const;`,
    `export const sourceDigests = ${JSON.stringify(sourceDigests, null, 2)} as const;`,
  ];
  for (const { constant, type, schema } of inputs.schemas) {
    sections.push(`export const ${constant} = ${JSON.stringify(schema, null, 2)} as const;`);
    sections.push(`export type ${type} = ${typeFromSchema(schema)};`);
  }
  sections.push('export type ErrorCode = ProblemDetails["error_code"];');
  sections.push("export type Feature = (typeof generatedCatalog.features)[number];");
  return `${sections.join("\n\n")}\n`;
}

async function listFiles(directory, prefix = "") {
  let entries;
  try {
    entries = await readdir(directory, { withFileTypes: true });
  } catch (error) {
    if (error !== null && typeof error === "object" && error.code === "ENOENT") {
      return [];
    }
    throw error;
  }
  const files = [];
  for (const entry of entries) {
    const relative = path.join(prefix, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await listFiles(path.join(directory, entry.name), relative)));
    } else {
      files.push(relative);
    }
  }
  return files;
}

async function checkOutput(outputDirectory, expected) {
  const actualFiles = await listFiles(outputDirectory);
  const problems = [];
  for (const name of Object.keys(expected)) {
    if (!actualFiles.includes(name)) {
      problems.push(`missing: ${name}`);
      continue;
    }
    const actual = await readFile(path.join(outputDirectory, name), "utf8");
    if (actual !== expected[name]) {
      problems.push(`modified: ${name}`);
    }
  }
  for (const name of actualFiles) {
    if (!Object.hasOwn(expected, name)) {
      problems.push(`extra: ${name}`);
    }
  }
  return problems.sort();
}

async function main() {
  const options = parseArguments(process.argv.slice(2));
  const inputs = await loadInputs(options.catalog);
  const expected = { [OUTPUT_FILE]: render(inputs) };
  if (options.check) {
    const problems = await checkOutput(options.out, expected);
    if (problems.length > 0) {
      throw new Error(`generated output drift:\n${problems.join("\n")}`);
    }
    console.log(`Generated output is current: ${Object.keys(expected).length} file`);
    return;
  }
  await mkdir(options.out, { recursive: true });
  for (const [name, contents] of Object.entries(expected)) {
    await writeFile(path.join(options.out, name), contents, "utf8");
  }
  console.log(`Generated ${Object.keys(expected).length} file in ${options.out}`);
}

main().catch((error) => {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
});
