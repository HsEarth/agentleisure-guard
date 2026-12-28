// What a journal, a report or a page may show of a text: key-shaped strings are cut to four characters, or replaced with tags when a
// redactor is given (createSecretRedactor, secrets.redaction: hmac). No Node imports.
import { KEY_SHAPES, redactSecrets } from "../agent-guard.mjs";

export function mask(value, redact = null) {
  if (typeof value === "string") {
    if (redact) return redactSecrets(value, redact).replace(/(Bearer\s+)([A-Za-z0-9._~+/=-]{12,})/gi, (_, name, token) => `${name}${redact(token)}`);
    let out = value;
    for (const shape of KEY_SHAPES) { shape.lastIndex = 0; out = out.replace(shape, match => `${match.slice(0, 4)}…[masked]`); }
    return out.replace(/(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}/gi, "$1[masked]");
  }
  if (Array.isArray(value)) return value.map(item => mask(item, redact));
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, /authorization|api[-_]?key|token|secret|password/i.test(key) && typeof item === "string" ? (redact ? redact(item) : "[masked]") : mask(item, redact)]));
  return value;
}
