// License keys for the paid hosted tiers (Pro, Team), checked offline with an Ed25519 public key from node:crypto.
// Nothing in this package asks for a key: the hook, the gateway, audit, proof, replay and every other command run the same without one.
//
// A key is ALG1.<payload>.<signature>, both parts base64url. The signature covers "ALG1.<payload>". The payload is JSON:
//   { v: 1, id, tier: "pro" | "team", seats, iat, exp }     iat and exp in seconds since 1970
import { createPublicKey, sign, verify } from "node:crypto";

export const LICENSE_PREFIX = "ALG1";
export const LICENSE_TIERS = Object.freeze(["pro", "team"]);
const MAX_KEY = 4096;
const MAX_SEATS = 100_000;
const CLOCK_SKEW = 300; // seconds a key may look like it was issued in the future
const DEFAULT_ENDPOINT = "https://agentleisure.com/api/team/license";

const FREE = Object.freeze({ tier: "free", seats: 1, id: null, issuedAt: null, expiresAt: null });
const refuse = (reason, extra = {}) => ({ valid: false, reason, ...FREE, ...extra });
// Node ignores stray characters in base64url. Only the one spelling an issuer writes is accepted, so a key has one form.
const decode = text => { const bytes = Buffer.from(text, "base64url"); return bytes.length && bytes.toString("base64url") === text ? bytes : null; };

/** An Ed25519 public key as PEM, as base64 of the DER (SPKI) form, or as a KeyObject. null when it is none of these. */
function readPublicKey(source) {
  if (!source) return null;
  try {
    const key = typeof source === "object" ? source
      : createPublicKey(/BEGIN PUBLIC KEY/.test(source) ? String(source).replace(/\\n/g, "\n") : { key: Buffer.from(String(source).trim(), "base64"), format: "der", type: "spki" });
    return key.type === "public" && key.asymmetricKeyType === "ed25519" ? key : null;
  } catch { return null; }
}

function checkPayload(data) {
  if (!data || typeof data !== "object" || Array.isArray(data) || data.v !== 1) return false;
  return typeof data.id === "string" && /^[\w.-]{1,80}$/.test(data.id) && LICENSE_TIERS.includes(data.tier)
    && Number.isInteger(data.seats) && data.seats >= 1 && data.seats <= MAX_SEATS
    && Number.isSafeInteger(data.iat) && data.iat > 0 && Number.isSafeInteger(data.exp) && data.exp > data.iat && data.exp < 1e11;
}

/** Checks a key offline. Never throws. A refused key gives tier "free", with the reason: missing, malformed, no_public_key, bad_signature,
 *  not_yet_valid or expired. Nothing from a key is reported before its signature was checked. */
export function verifyLicense(key, { publicKey = process.env.AGENTLEISURE_LICENSE_PUBLIC_KEY, now = Date.now() } = {}) {
  const text = typeof key === "string" ? key.trim() : "";
  if (!text) return refuse("missing");
  const parts = text.split(".");
  if (text.length > MAX_KEY || parts.length !== 3 || parts[0] !== LICENSE_PREFIX) return refuse("malformed");
  const payload = decode(parts[1]); const signature = decode(parts[2]);
  if (!payload || signature?.length !== 64) return refuse("malformed");
  const trusted = readPublicKey(publicKey);
  if (!trusted) return refuse("no_public_key");
  let genuine = false;
  try { genuine = verify(null, Buffer.from(`${LICENSE_PREFIX}.${parts[1]}`), trusted, signature); } catch { /* not genuine */ }
  if (!genuine) return refuse("bad_signature");
  let data;
  try { data = JSON.parse(payload.toString("utf8")); } catch { return refuse("malformed"); }
  if (!checkPayload(data)) return refuse("malformed");
  const facts = { id: data.id, issuedAt: new Date(data.iat * 1000).toISOString(), expiresAt: new Date(data.exp * 1000).toISOString() };
  if (data.iat * 1000 > now + CLOCK_SKEW * 1000) return refuse("not_yet_valid", facts);
  if (data.exp * 1000 <= now) return refuse("expired", facts);
  return { valid: true, reason: null, tier: data.tier, seats: data.seats, ...facts };
}

/** Issues a key. For whoever holds the private key; the package holds none. */
export function signLicense({ id, tier, seats = 1, expiresAt, issuedAt = Date.now() }, privateKey) {
  const seconds = value => Math.floor(new Date(value).getTime() / 1000);
  const data = { v: 1, id, tier, seats, iat: seconds(issuedAt), exp: seconds(expiresAt) };
  if (!checkPayload(data)) throw new TypeError("a license needs an id (letters, digits, . _ -), a tier (pro or team), whole seats from 1 and an expiresAt after issuedAt");
  const body = `${LICENSE_PREFIX}.${Buffer.from(JSON.stringify(data)).toString("base64url")}`;
  return `${body}.${sign(null, Buffer.from(body), privateKey).toString("base64url")}`;
}

/** Asks a server about a key, for example to learn that it was withdrawn. This sends the key to `endpoint` (https only). Never throws:
 *  a server that cannot be reached or answers something else gives the reason "unreachable". */
export async function verifyLicenseOnline(key, { endpoint = DEFAULT_ENDPOINT, fetch: send = globalThis.fetch, timeoutMs = 10_000 } = {}) {
  const text = typeof key === "string" ? key.trim() : "";
  if (!text) return refuse("missing");
  if (text.length > MAX_KEY) return refuse("malformed");
  try {
    if (new URL(endpoint).protocol !== "https:") return refuse("unreachable");
    const response = await send(endpoint, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ key: text }), redirect: "error", signal: AbortSignal.timeout(timeoutMs) });
    const body = await response.json();
    if (!response.ok || typeof body?.valid !== "boolean") return refuse("unreachable");
    if (!body.valid) return refuse(/^[a-z_]{1,40}$/.test(body.reason) ? body.reason : "refused");
    const time = value => (typeof value === "string" && !Number.isNaN(Date.parse(value)) ? new Date(value).toISOString() : null);
    if (!LICENSE_TIERS.includes(body.tier) || !Number.isInteger(body.seats) || body.seats < 1 || body.seats > MAX_SEATS) return refuse("unreachable");
    return { valid: true, reason: null, tier: body.tier, seats: body.seats, id: /^[\w.-]{1,80}$/.test(body.id) ? body.id : null, issuedAt: time(body.issued_at), expiresAt: time(body.expires_at) };
  } catch { return refuse("unreachable"); }
}

/** The license of this environment: AGENTLEISURE_LICENSE_KEY, checked offline. Without a key: { valid: false, reason: "missing", tier: "free" }. */
export const licenseStatus = ({ env = process.env, now = Date.now() } = {}) =>
  verifyLicense(env.AGENTLEISURE_LICENSE_KEY, { publicKey: env.AGENTLEISURE_LICENSE_PUBLIC_KEY, now });

const WHY = { missing: "no license key", malformed: "the key is not a license key, or part of it is missing", no_public_key: "there is no public key to check it with; set AGENTLEISURE_LICENSE_PUBLIC_KEY, or use --online",
  bad_signature: "the signature does not fit: the key was changed or comes from another issuer", not_yet_valid: "the key is not valid yet; check the clock of this machine", expired: "the key has expired",
  revoked: "the key was withdrawn", unreachable: "the license server gave no usable answer" };
const FREE_NOTE = "Every command of this package is free and works without a key.";

export function describeLicense(result) {
  if (result.valid) return `License valid: ${result.tier}, ${result.seats} seat${result.seats === 1 ? "" : "s"}${result.expiresAt ? `, until ${result.expiresAt.slice(0, 10)}` : ""}`;
  return result.reason === "missing" ? "Free mode, no license key" : `License not valid: ${WHY[result.reason] ?? "the server refused it"}${result.reason === "expired" && result.expiresAt ? ` (${result.expiresAt.slice(0, 10)})` : ""}`;
}

const USAGE = `usage: agentleisure-guard license [status] [--json]
       agentleisure-guard license verify [<key>] [--online] [--json]

Checks a Pro or Team license key. ${FREE_NOTE}
status        the key in AGENTLEISURE_LICENSE_KEY; having none is fine
verify <key>  this key. Without <key> the one in AGENTLEISURE_LICENSE_KEY, which keeps it out of the shell history
--online      ask agentleisure.com instead of checking offline. This sends the key there
Offline checks need the issuer's public key in AGENTLEISURE_LICENSE_PUBLIC_KEY.
Exit codes: 0 valid, or status without a key; 1 not valid; 2 wrong option.
`;

export async function runLicense(argv = [], { env = process.env, now = Date.now(), fetch: send = globalThis.fetch, out = text => process.stdout.write(text), err = text => process.stderr.write(text) } = {}) {
  const fail = message => { err(`${message}\n${USAGE}`); return 2; };
  if (argv.includes("--help")) { out(USAGE); return 0; }
  const unknown = argv.find(word => word.startsWith("-") && !["--json", "--online"].includes(word));
  if (unknown) return fail(`unknown option ${unknown}`);
  const [action = "status", given, ...more] = argv.filter(word => !word.startsWith("-"));
  if (!["status", "verify"].includes(action)) return fail("license knows status and verify"); // not repeated: it may be a key
  if (more.length || (action === "status" && given)) return fail("too many arguments");
  if (action === "status" && argv.includes("--online")) return fail("--online belongs to verify");
  const key = given ?? env.AGENTLEISURE_LICENSE_KEY;
  if (action === "verify" && !key) return fail("verify needs a key, or AGENTLEISURE_LICENSE_KEY");
  const result = argv.includes("--online") ? await verifyLicenseOnline(key, { fetch: send }) : verifyLicense(key, { publicKey: env.AGENTLEISURE_LICENSE_PUBLIC_KEY, now });
  out(argv.includes("--json") ? `${JSON.stringify(result, null, 2)}\n` : `${describeLicense(result)}\n${result.valid ? "" : `${FREE_NOTE}\n`}`);
  return result.valid || (action === "status" && result.reason === "missing") ? 0 : 1;
}
