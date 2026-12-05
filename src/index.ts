/**
 * webhookrelay-core (MIT) — Zero-Dependency TypeScript RFC 9421 & RFC 9530 Core.
 * Signs and verifies HTTP webhook messages over exact raw body bytes with RFC 9530 Content-Digest
 * and RFC 9421 HTTP Message Signatures (Ed25519 & HMAC-SHA256), preserving @method case & @query.
 */
import * as crypto from "node:crypto";

export type Rfc9421Alg = "ed25519" | "hmac-sha256";

export function createContentDigest(rawBody: Buffer, alg: "sha-256" | "sha-512" = "sha-256"): string {
  const b64 = crypto.createHash(alg === "sha-512" ? "sha512" : "sha256").update(rawBody).digest("base64");
  return `${alg}=:${b64}:`;
}

export function verifyContentDigest(headerValue: string | undefined, rawBody: Buffer): boolean {
  if (!headerValue) return false;
  const m = /^(sha-256|sha-512)=:([A-Za-z0-9+/]+=*):$/.exec(headerValue.trim());
  if (!m) return false;
  const alg = m[1]!;
  const provided = Buffer.from(m[2]!, "base64");
  const expected = crypto.createHash(alg === "sha-512" ? "sha512" : "sha256").update(rawBody).digest();
  return provided.length === expected.length && crypto.timingSafeEqual(provided, expected);
}

export function buildSignatureBase(
  components: string[],
  sigParams: string,
  msg: { method: string; url: string; contentDigest: string }
): string {
  const u = new URL(msg.url);
  const lines = components.map((c) => {
    if (c === "@method") return `"@method": ${msg.method}`;
    if (c === "@authority") return `"@authority": ${u.host.toLowerCase()}`;
    if (c === "@path") return `"@path": ${u.pathname || "/"}`;
    if (c === "@query") return `"@query": ${u.search || "?"}`;
    if (c === "content-digest") return `"content-digest": ${msg.contentDigest}`;
    throw new Error(`Unsupported component: ${c}`);
  });
  lines.push(`"@signature-params": ${sigParams}`);
  return lines.join("\n");
}

export function signWebhookRfc9421(input: {
  method: string;
  url: string;
  rawBody: Buffer;
  alg: Rfc9421Alg;
  keyId: string;
  privateKey?: crypto.KeyObject;
  hmacSecret?: string;
  createdSec?: number;
  expiresSec?: number;
  nonce?: string;
}): { headers: Record<string, string>; signatureBase: string; nonce: string } {
  const createdSec = input.createdSec ?? Math.floor(Date.now() / 1000);
  const expiresSec = input.expiresSec ?? createdSec + 300;
  const nonce = input.nonce ?? `n_${crypto.randomBytes(12).toString("hex")}`;
  const digest = createContentDigest(input.rawBody, "sha-256");
  const u = new URL(input.url);
  const comps = u.search ? ["@method", "@authority", "@path", "@query", "content-digest"] : ["@method", "@authority", "@path", "content-digest"];
  const sigParams = `(${comps.map((c) => `"${c}"`).join(" ")});created=${createdSec};expires=${expiresSec};keyid="${input.keyId}";alg="${input.alg}";nonce="${nonce}"`;
  const base = buildSignatureBase(comps, sigParams, { method: input.method, url: input.url, contentDigest: digest });
  const sigBytes =
    input.alg === "ed25519"
      ? crypto.sign(null, Buffer.from(base, "utf8"), input.privateKey!)
      : crypto.createHmac("sha256", input.hmacSecret!).update(base, "utf8").digest();
  return {
    headers: {
      "Content-Digest": digest,
      "Signature-Input": `sig1=${sigParams}`,
      Signature: `sig1=:${sigBytes.toString("base64")}:`,
    },
    signatureBase: base,
    nonce,
  };
}

export function verifyWebhookRfc9421(input: {
  method: string;
  url: string;
  rawBody: Buffer;
  headers: Record<string, string | undefined>;
  publicKey?: crypto.KeyObject;
  hmacSecret?: string;
  nowSec?: number;
  maxAgeSec?: number;
}): { valid: boolean; reason?: string } {
  const nowSec = input.nowSec ?? Math.floor(Date.now() / 1000);
  const maxAgeSec = input.maxAgeSec ?? 300;
  const digest = input.headers["Content-Digest"] ?? input.headers["content-digest"];
  if (!verifyContentDigest(digest, input.rawBody)) return { valid: false, reason: "content_digest_mismatch" };
  const sigInput = (input.headers["Signature-Input"] ?? input.headers["signature-input"] ?? "").trim();
  const sigHdr = (input.headers["Signature"] ?? input.headers["signature"] ?? "").trim();
  const inMatch = /^sig1=(\(([^)]+)\);created=(\d+);expires=(\d+);keyid="([^"]+)";alg="(ed25519|hmac-sha256)";nonce="([^"]+)")$/.exec(sigInput);
  const sigMatch = /^sig1=:([A-Za-z0-9+/]+=*):$/.exec(sigHdr);
  if (!inMatch || !sigMatch) return { valid: false, reason: "malformed_signature_headers" };
  const rawParams = inMatch[1]!;
  const comps = inMatch[2]!.split(" ").map((s) => s.replace(/^"|"$/g, ""));
  const created = Number(inMatch[3]);
  const expires = Number(inMatch[4]);
  const alg = inMatch[6] as Rfc9421Alg;
  if (created > nowSec + 60 || nowSec - created > maxAgeSec || expires <= created || nowSec >= expires) {
    return { valid: false, reason: "timestamp_outside_window" };
  }
  const base = buildSignatureBase(comps, rawParams, { method: input.method, url: input.url, contentDigest: digest! });
  const sigBuf = Buffer.from(sigMatch[1]!, "base64");
  if (alg === "ed25519") {
    if (!input.publicKey || sigBuf.length !== 64) return { valid: false, reason: "invalid_ed25519_key_or_sig" };
    return crypto.verify(null, Buffer.from(base, "utf8"), input.publicKey, sigBuf) ? { valid: true } : { valid: false, reason: "signature_mismatch" };
  }
  if (!input.hmacSecret) return { valid: false, reason: "missing_hmac_secret" };
  const expected = crypto.createHmac("sha256", input.hmacSecret).update(base, "utf8").digest();
  return sigBuf.length === expected.length && crypto.timingSafeEqual(sigBuf, expected) ? { valid: true } : { valid: false, reason: "signature_mismatch" };
}
