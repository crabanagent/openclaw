// Fetch capture and the standalone proxy share the same per-exchange redaction policy.
import { isHeadersLike, type HeadersLike } from "../infra/fetch-headers.js";
import {
  collectRequestHeaderSecretValues,
  createExactSecretValueRedactor,
} from "../infra/request-header-secrets.js";
import {
  MIN_SECRET_VALUE_LENGTH,
  redactRegisteredSecretValues,
} from "../logging/secret-redaction-registry.js";
import { isLikelySensitiveModelProviderHeaderName } from "../secrets/model-provider-header-policy.js";

export const REDACTED_CAPTURE_HEADER_VALUE = "[REDACTED]";

type CaptureHeaders = HeadersLike | Record<string, string | string[] | undefined> | undefined;
export type CaptureShortValueRedactor = ReturnType<typeof createExactSecretValueRedactor>;

export function redactCaptureText(
  value: string,
  redactShort?: CaptureShortValueRedactor,
  truncated = false,
): string {
  const registered = redactRegisteredSecretValues(value, () => REDACTED_CAPTURE_HEADER_VALUE);
  return redactShort ? redactShort(registered, truncated) : registered;
}

function isSensitiveCaptureHeaderName(name: string): boolean {
  const normalized = name.trim().toLowerCase();
  return (
    isLikelySensitiveModelProviderHeaderName(normalized) ||
    normalized === "cookie" ||
    normalized === "set-cookie" ||
    normalized.includes("session")
  );
}

export function redactedCaptureHeaders(
  headers: CaptureHeaders,
  options: {
    additionalSensitiveNames?: Iterable<string>;
    onSensitiveHeader?: (name: string, value: string) => void;
    redactShort?: CaptureShortValueRedactor;
  } = {},
): Record<string, string> | undefined {
  if (!headers) {
    return undefined;
  }
  const additionalSensitive = new Set(
    [...(options.additionalSensitiveNames ?? [])].map((name) => name.trim().toLowerCase()),
  );
  const entries = isHeadersLike(headers) ? Array.from(headers.entries()) : Object.entries(headers);
  const redacted: Record<string, string> = {};
  for (const [name, value] of entries) {
    // Innocuous names still need value redaction for registered secrets.
    if (additionalSensitive.has(name.trim().toLowerCase()) || isSensitiveCaptureHeaderName(name)) {
      if (options.onSensitiveHeader && value !== undefined) {
        for (const item of Array.isArray(value) ? value : [value]) {
          options.onSensitiveHeader(name, item);
        }
      }
      redacted[name] = REDACTED_CAPTURE_HEADER_VALUE;
      continue;
    }
    const flattened = Array.isArray(value) ? value.join(", ") : (value ?? "");
    redacted[name] = redactCaptureText(flattened, options.redactShort);
  }
  return redacted;
}

export function prepareCaptureRequestHeaders(
  headers: CaptureHeaders,
  additionalSensitiveNames?: Iterable<string>,
) {
  const sensitiveHeaders: [string, string][] = [];
  const requestHeaders = redactedCaptureHeaders(headers, {
    additionalSensitiveNames,
    onSensitiveHeader: (name, value) => sensitiveHeaders.push([name, value]),
  });
  // A short credential can also be an ordinary word. Match it only in this exchange.
  const shortValues = collectRequestHeaderSecretValues(sensitiveHeaders).filter(
    (value) => value.length > 0 && value.length < MIN_SECRET_VALUE_LENGTH,
  );
  return {
    headers: requestHeaders,
    redactShort: shortValues.length ? createExactSecretValueRedactor(shortValues) : undefined,
  };
}
