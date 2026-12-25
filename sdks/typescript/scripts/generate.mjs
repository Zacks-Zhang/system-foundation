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
const TYPESCRIPT_GENERATOR_VERSION = "0.6.0";
const EXPECTED_GENERATION_PROFILE = {
  profile_schema: "omni.foundation.generation-profile.v1",
  profile_version: "1.0.0",
  digest: "sha256:eae6266e15837ab6234aaa6108087a73657cd670247e2174907f9f6ea98ae45d",
};

const STRUCTURAL_KEYWORDS = new Set([
  "$defs",
  "$id",
  "$ref",
  "$schema",
  "additionalProperties",
  "allOf",
  "anyOf",
  "const",
  "else",
  "enum",
  "exclusiveMinimum",
  "if",
  "items",
  "not",
  "oneOf",
  "properties",
  "required",
  "then",
  "title",
  "type",
]);

const VALIDATION_KEYWORDS = new Set([
  "description",
  "format",
  "maxItems",
  "maxLength",
  "maxProperties",
  "maximum",
  "minItems",
  "minLength",
  "minProperties",
  "minimum",
  "pattern",
  "propertyNames",
  "uniqueItems",
  "x-bounded-map",
  "x-contract-version",
  "x-deduplicate-before-digest",
  "x-generation-profile",
  "x-machine-identity",
  "x-revision-max",
  "x-source-id",
  "x-unordered",
]);

const LEGACY_CONSTANTS = new Map([
  ["WorkloadRegistrationDescriptorPreimage", "descriptorPreimageSchema"],
  ["WorkloadRegistrationDescriptor", "descriptorSchema"],
]);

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
  if (!isObject(value)) throw new Error(`${label} must be an object`);
  return value;
}

function sameFlatObject(left, right) {
  if (!isObject(left) || !isObject(right)) return false;
  const leftKeys = Object.keys(left).sort();
  const rightKeys = Object.keys(right).sort();
  return leftKeys.length === rightKeys.length
    && leftKeys.every((key, index) => key === rightKeys[index] && left[key] === right[key]);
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

function pascalCase(value) {
  return value
    .split(/[^A-Za-z0-9]+/)
    .filter(Boolean)
    .map((part) => part[0].toUpperCase() + part.slice(1))
    .join("");
}

function lowerFirst(value) {
  return value[0].toLowerCase() + value.slice(1);
}

function schemaConstantName(title) {
  if (!/^[A-Z][A-Za-z0-9]*$/.test(title)) {
    throw new Error(`schema title is not a TypeScript type name: ${title}`);
  }
  return `${lowerFirst(title)}Schema`;
}

function decodePointerSegment(value) {
  return value.replaceAll("~1", "/").replaceAll("~0", "~");
}

function rejectRetiredSchemaKeywords(value, location) {
  if (Array.isArray(value)) {
    value.forEach((item, index) => rejectRetiredSchemaKeywords(item, `${location}[${index}]`));
    return;
  }
  if (!isObject(value)) return;
  for (const [key, child] of Object.entries(value)) {
    const childLocation = `${location}.${key}`;
    if (key === "x-catalog-digest") {
      throw new Error(`retired x-catalog-digest schema annotation at ${childLocation}`);
    }
    rejectRetiredSchemaKeywords(child, childLocation);
  }
}

function ensureSchemaKeywords(schema, label) {
  for (const key of Object.keys(schema)) {
    if (!STRUCTURAL_KEYWORDS.has(key) && !VALIDATION_KEYWORDS.has(key)) {
      throw new Error(`unsupported schema keyword at ${label}: ${key}`);
    }
  }
}

function union(types) {
  const unique = [...new Set(types)];
  if (unique.length === 0) throw new Error("schema union must not be empty");
  return unique.map((type) => (type.includes(" | ") ? `(${type})` : type)).join(" | ");
}

function intersection(types) {
  const unique = [...new Set(types.filter((type) => type !== "unknown"))];
  if (unique.length === 0) return "unknown";
  return unique.map((type) => (type.includes(" | ") ? `(${type})` : type)).join(" & ");
}

function isConditionalOnly(schema) {
  return schema.if !== undefined || schema.then !== undefined || schema.else !== undefined || schema.not !== undefined;
}

function resolveRef(reference, context, registry) {
  if (reference === "#") return context.root.title;
  if (!reference.startsWith("#/")) {
    throw new Error(`external schema reference is unsupported: ${reference}`);
  }
  const parts = reference.slice(2).split("/").map(decodePointerSegment);
  if (parts[0] !== "$defs" || parts.length !== 2) {
    throw new Error(`unsupported schema reference: ${reference}`);
  }
  const definition = registry.rootDefinitions.get(context.root.path)?.get(parts[1]);
  if (definition === undefined) throw new Error(`unresolved schema reference: ${reference}`);
  return definition.name;
}

function objectType(schema, context, registry) {
  if (schema["x-bounded-map"] === true) {
    if (!isObject(schema.additionalProperties)) {
      throw new Error("bounded map requires an additionalProperties schema");
    }
    return `Readonly<Record<string, ${typeFromSchema(schema.additionalProperties, context, registry)}>>`;
  }
  if (schema.additionalProperties !== false) {
    throw new Error("generated objects require additionalProperties:false or x-bounded-map:true");
  }
  const properties = requireObject(schema.properties ?? {}, "object properties");
  if (!Array.isArray(schema.required) || !schema.required.every((item) => typeof item === "string")) {
    throw new Error("object required must be a string array");
  }
  const required = new Set(schema.required);
  for (const name of required) {
    if (!Object.hasOwn(properties, name)) throw new Error(`required property has no schema: ${name}`);
  }
  const members = Object.entries(properties).map(([name, propertySchema]) => {
    if (!isObject(propertySchema) && typeof propertySchema !== "boolean") {
      throw new Error(`property schema is not an object: ${name}`);
    }
    const optional = required.has(name) ? "" : "?";
    return `  readonly ${JSON.stringify(name)}${optional}: ${typeFromSchema(propertySchema, context, registry)};`;
  });
  return members.length === 0 ? "Readonly<Record<string, never>>" : `{\n${members.join("\n")}\n}`;
}

function typeFromSchema(schema, context, registry) {
  if (schema === false) return "never";
  if (schema === true) throw new Error("unrestricted schema is unsupported");
  requireObject(schema, "type schema");
  ensureSchemaKeywords(schema, `${context.root.path}:${context.name}`);

  const types = [];
  if (Object.hasOwn(schema, "const")) types.push(jsonLiteral(schema.const));
  if (Object.hasOwn(schema, "enum")) {
    if (!Array.isArray(schema.enum) || schema.enum.length === 0) throw new Error("schema enum must be non-empty");
    types.push(union(schema.enum.map(jsonLiteral)));
  }
  if (Object.hasOwn(schema, "anyOf")) {
    if (!Array.isArray(schema.anyOf) || schema.anyOf.length === 0) throw new Error("schema anyOf must be non-empty");
    types.push(union(schema.anyOf.map((item) => typeFromSchema(item, context, registry))));
  }
  if (Object.hasOwn(schema, "oneOf")) {
    if (!Array.isArray(schema.oneOf) || schema.oneOf.length === 0) throw new Error("schema oneOf must be non-empty");
    types.push(union(schema.oneOf.map((item) => typeFromSchema(item, context, registry))));
  }
  if (Object.hasOwn(schema, "allOf")) {
    if (!Array.isArray(schema.allOf) || schema.allOf.length === 0) throw new Error("schema allOf must be non-empty");
    types.push(intersection(schema.allOf.map((item) => typeFromSchema(item, context, registry))));
  }
  if (typeof schema.$ref === "string") types.push(resolveRef(schema.$ref, context, registry));

  if (Array.isArray(schema.type)) {
    types.push(union(schema.type.map((type) => typeFromSchema({ ...schema, type }, context, registry))));
  } else if (typeof schema.type === "string") {
    switch (schema.type) {
      case "string":
        types.push("string");
        break;
      case "number":
      case "integer":
        types.push("number");
        break;
      case "boolean":
        types.push("boolean");
        break;
      case "null":
        types.push("null");
        break;
      case "array": {
        if (!isObject(schema.items) && typeof schema.items !== "boolean") {
          throw new Error("array items schema is required for generated types");
        }
        types.push(`ReadonlyArray<${typeFromSchema(schema.items, context, registry)}>`);
        break;
      }
      case "object":
        types.push(objectType(schema, context, registry));
        break;
      default:
        throw new Error(`unsupported schema type: ${schema.type}`);
    }
  } else if (
    schema.properties !== undefined || schema.additionalProperties !== undefined || schema["x-bounded-map"] === true
  ) {
    types.push(objectType(schema, context, registry));
  }

  if (types.length === 0) {
    if (isConditionalOnly(schema)) return "unknown";
    throw new Error(`schema has no supported type constructor at ${context.root.path}:${context.name}`);
  }
  if (types.length === 1) return types[0];
  return intersection(types);
}

async function loadInputs(catalogPath) {
  const catalogBytes = await readFile(catalogPath);
  const catalog = requireObject(parseJson(catalogBytes, catalogPath), "catalog");
  rejectRetiredSchemaKeywords(catalog, catalogPath);
  if (Object.hasOwn(catalog, "catalog_digest")) {
    throw new Error("catalog contains the retired catalog_digest field");
  }
  if (isObject(catalog.source) && Object.hasOwn(catalog.source, "sha256")) {
    throw new Error("catalog contains the retired source.sha256 field");
  }
  const machineIdentity = catalog.machine_identity;
  if (
    !isObject(machineIdentity) ||
    Object.keys(machineIdentity).length !== 2 ||
    machineIdentity.algorithm !== "omni.foundation.catalog-machine-identity.v1" ||
    typeof machineIdentity.digest !== "string" ||
    !/^sha256:[0-9a-f]{64}$/.test(machineIdentity.digest)
  ) {
    throw new Error("catalog requires a valid structured machine_identity");
  }
  if (!sameFlatObject(catalog.generation_profile, EXPECTED_GENERATION_PROFILE)) {
    throw new Error("catalog generation_profile is unknown or does not match the locked profile");
  }
  if (!Array.isArray(catalog.artifacts)) {
    throw new Error("catalog requires artifacts");
  }
  const schemaArtifacts = catalog.artifacts
    .filter((artifact) => isObject(artifact) && artifact.kind === "json-schema")
    .sort((left, right) => left.path.localeCompare(right.path));
  if (schemaArtifacts.length === 0) throw new Error("catalog contains no JSON Schema artifacts");

  const seenPaths = new Set();
  const seenTitles = new Set();
  const roots = [];
  for (const artifact of schemaArtifacts) {
    if (typeof artifact.path !== "string" || typeof artifact.sha256 !== "string" || typeof artifact.source_id !== "string") {
      throw new Error("schema artifact requires path, sha256 and source_id");
    }
    if (seenPaths.has(artifact.path)) throw new Error(`duplicate schema artifact path: ${artifact.path}`);
    seenPaths.add(artifact.path);
    const schemaPath = path.resolve(path.dirname(catalogPath), artifact.path);
    const relativePath = path.relative(path.dirname(catalogPath), schemaPath);
    if (relativePath.startsWith("..") || path.isAbsolute(relativePath)) {
      throw new Error(`schema artifact escapes catalog directory: ${artifact.path}`);
    }
    const schemaBytes = await readFile(schemaPath);
    const actualDigest = sha256(schemaBytes);
    if (actualDigest !== artifact.sha256) throw new Error(`schema digest mismatch: ${artifact.path}`);
    const schema = requireObject(parseJson(schemaBytes, schemaPath), artifact.path);
    rejectRetiredSchemaKeywords(schema, schemaPath);
    if (!sameFlatObject(schema["x-machine-identity"], machineIdentity)) {
      throw new Error(`x-machine-identity mismatch: ${artifact.path}`);
    }
    if (!sameFlatObject(schema["x-generation-profile"], catalog.generation_profile)) {
      throw new Error(`x-generation-profile mismatch: ${artifact.path}`);
    }
    if (typeof schema.title !== "string" || seenTitles.has(schema.title)) {
      throw new Error(`missing or duplicate schema title: ${String(schema.title)}`);
    }
    seenTitles.add(schema.title);
    const runtimeSchema = structuredClone(schema);
    delete runtimeSchema["x-machine-identity"];
    delete runtimeSchema["x-generation-profile"];
    roots.push({
      title: schema.title,
      constant: schemaConstantName(schema.title),
      path: artifact.path,
      sourceId: artifact.source_id,
      schema: runtimeSchema,
      source: { path: artifact.path, sha256: actualDigest },
    });
  }

  const rootDefinitions = new Map();
  const definitions = [];
  const typeNames = new Set(roots.map((root) => root.title));
  for (const root of roots) {
    const rootDefinitionsForPath = new Map();
    rootDefinitions.set(root.path, rootDefinitionsForPath);
    const definitionsValue = root.schema.$defs ?? {};
    if (!isObject(definitionsValue)) throw new Error(`$defs must be an object: ${root.path}`);
    for (const [key, schema] of Object.entries(definitionsValue)) {
      requireObject(schema, `$defs/${key}`);
      const baseName = `${root.title}${pascalCase(key)}`;
      if (!/^[A-Z][A-Za-z0-9]*$/.test(baseName)) {
        throw new Error(`generated invalid definition type name: ${baseName}`);
      }
      // S07 intentionally has both ExecutionPermit.request_id and
      // ExecutionPermitRequest.id. The mechanical root-plus-key naming would
      // otherwise give both the same TypeScript name even though the schemas
      // refer to different closed objects. Disambiguate a later definition
      // without changing its schema or the type of the first definition.
      let name = baseName;
      let ordinal = 2;
      while (typeNames.has(name)) {
        name = `${baseName}Definition${ordinal}`;
        ordinal += 1;
      }
      typeNames.add(name);
      rootDefinitionsForPath.set(key, { name, schema });
      definitions.push({ name, schema, root });
    }
  }

  return { catalog, catalogSha256: sha256(catalogBytes), roots, definitions, registry: { rootDefinitions } };
}

function render(inputs) {
  const sourceDigests = {
    catalog: { path: "catalog.json", sha256: inputs.catalogSha256 },
    machineIdentity: inputs.catalog.machine_identity,
    generationProfile: inputs.catalog.generation_profile,
    generatorVersion: TYPESCRIPT_GENERATOR_VERSION,
    schemas: inputs.roots.map(({ source }) => source),
  };
  const sections = [
    "// Generated from the Foundation catalog and its referenced schemas. Do not edit.",
    `export const generatedCatalog = ${JSON.stringify(inputs.catalog, null, 2)} as const;`,
    `export const sourceDigests = ${JSON.stringify(sourceDigests, null, 2)} as const;`,
    "export const policyOperations = generatedCatalog.policy_operation_inventory;",
    "export const policyOperationStageAllowlist = generatedCatalog.policy_operation_stage_allowlist;",
    "export const removedPolicyOperations = generatedCatalog.policy_operation_registry.removed_operations;",
    "export type PolicyOperation = (typeof policyOperations)[number][\"operation\"];",
  ];
  for (const root of inputs.roots) {
    sections.push(`export const ${root.constant} = ${JSON.stringify(root.schema, null, 2)} as const;`);
  }
  // Per-schema constants keep their literal types; the lookup tables are annotated
  // explicitly so the compiler never serializes one combined type for every schema
  // (TS7056 once the inlined S06 schemas made that inferred type exceed the limit).
  const titleUnion = inputs.roots.map((root) => JSON.stringify(root.title)).join(" | ");
  sections.push(`export type SchemaTitle = ${titleUnion};`);
  sections.push(
    `export const schemasByPath: Readonly<Record<string, Record<string, unknown>>> = {\n${inputs.roots.map((root) => `  ${JSON.stringify(root.path)}: ${root.constant},`).join("\n")}\n};`,
  );
  sections.push(
    `export const schemasByTitle: Readonly<Record<SchemaTitle, Record<string, unknown>>> = {\n${inputs.roots.map((root) => `  ${JSON.stringify(root.title)}: ${root.constant},`).join("\n")}\n};`,
  );
  for (const root of inputs.roots) {
    const context = { root, name: root.title };
    sections.push(`export type ${root.title} = ${typeFromSchema(root.schema, context, inputs.registry)};`);
  }
  for (const definition of inputs.definitions) {
    const context = { root: definition.root, name: definition.name };
    sections.push(
      `export type ${definition.name} = ${typeFromSchema(definition.schema, context, inputs.registry)};`,
    );
  }
  for (const [title, constant] of LEGACY_CONSTANTS) {
    const root = inputs.roots.find((candidate) => candidate.title === title);
    if (root !== undefined) sections.push(`export const ${constant} = ${root.constant};`);
  }
  const problemType = inputs.roots.find((root) => root.title === "Problem");
  if (problemType === undefined) throw new Error("catalog is missing Problem schema");
  sections.push("export type ProblemDetails = Problem;");
  sections.push('export type ErrorCode = Problem["error_code"];');
  sections.push("export type Feature = (typeof generatedCatalog.features)[number];");
  return `${sections.join("\n\n")}\n`;
}

async function listFiles(directory, prefix = "") {
  let entries;
  try {
    entries = await readdir(directory, { withFileTypes: true });
  } catch (error) {
    if (error !== null && typeof error === "object" && error.code === "ENOENT") return [];
    throw error;
  }
  const files = [];
  for (const entry of entries) {
    const relative = path.join(prefix, entry.name);
    if (entry.isDirectory()) files.push(...(await listFiles(path.join(directory, entry.name), relative)));
    else files.push(relative);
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
    if (actual !== expected[name]) problems.push(`modified: ${name}`);
  }
  for (const name of actualFiles) {
    if (!Object.hasOwn(expected, name)) problems.push(`extra: ${name}`);
  }
  return problems.sort();
}

async function main() {
  const options = parseArguments(process.argv.slice(2));
  const inputs = await loadInputs(options.catalog);
  const expected = { [OUTPUT_FILE]: render(inputs) };
  if (options.check) {
    const problems = await checkOutput(options.out, expected);
    if (problems.length > 0) throw new Error(`generated output drift:\n${problems.join("\n")}`);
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
