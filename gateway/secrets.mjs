// Secrets Shield, gateway side: secrets that would reach the model inside a request (a tool result that printed
// .env, a key pasted into a file) are found and, in enforce mode, replaced with stable labels before the request
// leaves the machine. The same secret always gets the same label, so the agent can refer to it and the prompt cache
// prefix stays the same from one call to the next. With secrets.redaction: hmac the label is a tag, [SECRET:NAME:a3f9c1] for a value
// from .env and [SECRET:a3f9c1] for a key-shaped string: the same within a session, unrelated in the next one.
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { KEY_SHAPES } from "../agent-guard.mjs";

const SECRET_NAME = /(KEY|SECRET|TOKEN|PASS(WORD|WD)?|PRIVATE|CREDENTIAL|DSN|AUTH|SIGNING|SESSION|COOKIE|CERT|SALT)/i;
const short = value => createHash("sha256").update(value).digest("hex").slice(0, 6);

// Values from .env files in the given folders that look like secrets (same rule as the hook): a secret-sounding
// name, credentials inside a URL, or a long random-looking string. Plain config is left alone.
export function collectSecrets(roots = []) {
  const found = new Map();
  for (const root of roots) {
    let names = [];
    try { names = readdirSync(root).filter(name => /^\.env(\..+)?$/.test(name) && !/\.(example|sample|template)$/.test(name)); } catch { continue; }
    for (const name of names) {
      const path = join(root, name);
      if (!existsSync(path)) continue;
      for (const line of readFileSync(path, "utf8").split(/\r?\n/)) {
        const match = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*["']?([^"'\s#]+)/.exec(line);
        if (!match || match[2].length < 12) continue;
        const [, key, value] = match;
        const urlCredentials = /^[a-z][a-z0-9+.-]*:\/\/[^/\s:@]+:([^@\s]+)@/i.exec(value);
        if (urlCredentials) { found.set(urlCredentials[1], `[secret:${key}_PASSWORD]`); continue; }
        if (/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) continue;
        if (SECRET_NAME.test(key) || (value.length >= 24 && /[a-z]/i.test(value) && /\d/.test(value) && !/[\s/]/.test(value))) found.set(value, `[secret:${key}]`);
      }
    }
  }
  return found; // value -> label
}

// Replace secrets in one string: known .env values first (longest first), then key-shaped strings.
export function maskText(text, secrets, hits, redact = null) {
  let out = text;
  for (const [value, name] of [...secrets.entries()].sort((a, b) => b[0].length - a[0].length)) {
    if (!out.includes(value)) continue;
    const label = redact ? redact(value, name.slice("[secret:".length, -1)) : name;
    hits.set(label, (hits.get(label) ?? 0) + out.split(value).length - 1);
    out = out.split(value).join(label);
  }
  for (const shape of KEY_SHAPES) {
    shape.lastIndex = 0;
    out = out.replace(shape, match => {
      if (/^\[secret:/.test(match)) return match;
      // The public start of the key type only: a looser pattern once took the letters of the key along.
      const kind = /^(?:[sr]k_(?:live|test)|github_pat|gh[a-z]|whsec|npm)(?=_)/.exec(match)?.[0] ?? match.slice(0, 4);
      const label = redact ? redact(match) : `[secret:${kind}#${short(match)}]`;
      hits.set(label, (hits.get(label) ?? 0) + 1);
      return label;
    });
  }
  return out;
}

// Walks a request body. With `apply` the strings are replaced; without it only the hits are counted (warn mode).
export function maskRequest(body, secrets, apply, redact = null) {
  const hits = new Map();
  const walk = value => {
    if (typeof value === "string") { const masked = maskText(value, secrets, hits, redact); return apply ? masked : value; }
    if (Array.isArray(value)) return value.map(walk);
    if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, walk(item)]));
    return value;
  };
  const out = walk(body);
  return { body: out, hits: Object.fromEntries(hits) };
}
