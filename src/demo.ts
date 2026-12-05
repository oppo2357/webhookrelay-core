import * as crypto from "node:crypto";
import { signWebhookRfc9421, verifyWebhookRfc9421 } from "./index.js";

const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
const url = "https://hooks.partner.example/v1/events?tenant=acme";
const body = Buffer.from('{"event":"invoice.paid","amount":4900}', "utf8");

const signed = signWebhookRfc9421({ method: "POST", url, rawBody: body, alg: "ed25519", keyId: "wr-2026-01", privateKey });
console.log("1. Signed Headers:", signed.headers);
console.log("2. Valid Verification:", verifyWebhookRfc9421({ method: "POST", url, rawBody: body, headers: signed.headers, publicKey }));
console.log("3. Tampered Body Blocked:", verifyWebhookRfc9421({ method: "POST", url, rawBody: Buffer.from('{"event":"invoice.paid","amount":9900}'), headers: signed.headers, publicKey }));
console.log("4. Cross-Query Replay Blocked:", verifyWebhookRfc9421({ method: "POST", url: "https://hooks.partner.example/v1/events?tenant=evil", rawBody: body, headers: signed.headers, publicKey }));
