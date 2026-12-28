import { ContractError } from "@foundation/sdk-core";

/** Build a ContractError for runtime-only stable error codes. */
export function contractError(code: string, message: string): ContractError {
  return new ContractError(code as never, message);
}

export function isContractError(value: unknown): value is ContractError {
  return value instanceof ContractError;
}

export function errorCodeOf(error: unknown): string {
  return error instanceof ContractError ? String(error.error_code) : "";
}

export function errorName(error: unknown): string {
  if (error instanceof Error) return error.constructor.name;
  return typeof error;
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isDate(value: unknown): value is Date {
  return value instanceof Date && Number.isFinite(value.getTime());
}

export function requireDate(value: unknown, label: string): Date {
  if (!isDate(value)) throw contractError("invalid_request", `${label} must be a Date`);
  return value;
}

export function requireNonEmptyString(value: unknown, label: string, max = 512): string {
  if (typeof value !== "string" || value.length === 0 || value.length > max) {
    throw contractError("invalid_request", `${label} must be a bounded non-empty string`);
  }
  return value;
}
