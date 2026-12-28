// What a journal, a report or a page may show of a text: key-shaped strings are cut to four characters. No Node imports.
import { KEY_SHAPES } from "../agent-guard.mjs";

export function mask(value) {
  if (typeof value === "string") {
    let out = value;
    for (const shape of KEY_SHAPES) { shape.lastIndex = 0; out = out.replace(shape, match => `${match.slice(0, 4)}…[masked]`); }
    return out.replace(/(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}/gi, "$1[masked]");
  }
  if (Array.isArray(value)) return value.map(mask);
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, /authorization|api[-_]?key|token|secret|password/i.test(key) && typeof item === "string" ? "[masked]" : mask(item)]));
  return value;
}
