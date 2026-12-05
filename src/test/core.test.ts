import * as assert from "node:assert/strict";
import * as crypto from "node:crypto";
import { test } from "node:test";
import { signWebhookRfc9421, verifyWebhookRfc9421 } from "../index.js";

test("webhookrelay-core signs & verifies RFC 9421 Ed25519 + Content-Digest and blocks tamper/replay", () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const url = "https://hooks.partner.example/v1/events?env=prod";
  const body = Buffer.from('{"id":1}', "utf8");
  const now = 1_765_000_000;
  const s = signWebhookRfc9421({ method: "POST", url, rawBody: body, alg: "ed25519", keyId: "k1", privateKey, createdSec: now, expiresSec: now + 300 });
  assert.equal(verifyWebhookRfc9421({ method: "POST", url, rawBody: body, headers: s.headers, publicKey, nowSec: now }).valid, true);
  assert.equal(verifyWebhookRfc9421({ method: "POST", url, rawBody: Buffer.from('{"id":2}'), headers: s.headers, publicKey, nowSec: now }).valid, false);
  assert.equal(verifyWebhookRfc9421({ method: "post", url, rawBody: body, headers: s.headers, publicKey, nowSec: now }).valid, false);
  assert.equal(verifyWebhookRfc9421({ method: "POST", url, rawBody: body, headers: s.headers, publicKey, nowSec: now + 300 }).valid, false);
});
