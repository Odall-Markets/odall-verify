// The caller derives the signing key from verified TDX evidence. The receipt supplies no keys.
const digest = value => typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
export const maxBytes = 16384;
const utf8 = new TextEncoder();
const invalid = (message) => { throw new Error(message); };

// RFC 8785 for the receipt's restricted ASCII, safe integer data model.
function canonical(value, depth = 0) {
  if (depth > 10) invalid("format");
  if (Array.isArray(value)) return "[" + value.map(v => canonical(v, depth + 1)).join(",") + "]";
  if (value && typeof value === "object") {
    return "{" + Object.keys(value).sort().map(k =>
      JSON.stringify(k) + ":" + canonical(value[k], depth + 1)).join(",") + "}";
  }
  if (typeof value === "number" && !Number.isSafeInteger(value)) invalid("format");
  return JSON.stringify(value);
}

export async function verifyReceipt(text, fingerprint, pin) {
  if (utf8.encode(text).length > maxBytes) invalid("size");
  if (fingerprint && !digest(fingerprint)) invalid("fingerprint");
  // Require unambiguous JSON. Reject duplicate fields, lossy numbers and escapes
  // outside the signed receipt profile instead of accepting last-key-wins.
  let r;
  try {
    r = JSON.parse(text);
    const compact = text.replace(/"(?:[^"\\]|\\.)*"|[ \t\r\n]+/g, s => s.startsWith('"') ? s : "");
    if (compact !== JSON.stringify(r) || /[^ -~]/.test(compact)) invalid("format");
  } catch { invalid("format"); }
  if (r?.v !== 2 || r.kind !== "trishool-receipt") invalid("format");
  if (r.box?.attestation_id !== pin.attestation || r.session_id !== "sha256:" + pin.attestation)
    invalid("session");
  const {signature, ...unsigned} = r;
  if (typeof signature !== "string" || !/^[A-Za-z0-9_-]{86}$/.test(signature)) invalid("signature");
  const base64 = signature.replaceAll("-", "+").replaceAll("_", "/") + "==";
  const binary = atob(base64);
  if (btoa(binary) !== base64) invalid("signature");
  const bytes = Uint8Array.from(pin.key.match(/../g), h => parseInt(h,16));
  const payload = utf8.encode(canonical(unsigned));
  let verified, keyId;
  try {
    const key = await crypto.subtle.importKey("raw", bytes, "Ed25519", false, ["verify"]);
    const hash = await crypto.subtle.digest("SHA-256", bytes);
    keyId = "ed25519:" + Array.from(new Uint8Array(hash, 0, 16), b => b.toString(16).padStart(2,"0")).join("");
    verified = await crypto.subtle.verify("Ed25519", key, Uint8Array.from(binary, c => c.charCodeAt(0)), payload);
  } catch { invalid("ed25519"); }
  if (!verified || r.key_id !== keyId) invalid("signature");
  const t = r.times;
  if (!t || ![t.received_at,t.first_token_at,t.finished_at].every(Number.isSafeInteger) ||
      !(pin.start <= t.received_at && t.received_at <= t.first_token_at &&
        t.first_token_at <= t.finished_at && t.finished_at === r.served_at && r.served_at <= pin.end))
    invalid("window");
  if (r.box.server_id !== pin.box || r.box.box_release_id !== pin.release ||
      ![pin.model,pin.legacyReceiptModel].includes(r.model) || r.model_release_id !== pin.modelRelease ||
      r.weights_root !== pin.weights || r.weights_manifest_hash !== "sha256:" + pin.manifest)
    invalid("release");
  if (r.status !== 200 || r.method !== "POST" || r.outcome !== "completed" ||
      !["stop","length","tool_calls"].includes(r.finish_reason) ||
      !/^rcpt-[A-Za-z0-9_-]{10,90}$/.test(r.receipt_id)) invalid("completion");
  const e = r.e2ee;
  if (r.endpoint !== "/v1/e2e/chat/completions" || r.served?.sealed !== true ||
      r.served?.trust !== "hardware" || e?.response_sealed !== true ||
      e.scheme !== "mlkem768-hkdf-sha256-chacha20poly1305-gzip" ||
      !/^mlkem768:[a-f0-9]{32}$/.test(e.e2ee_key_id) ||
      ![e.request_blob_sha256,e.kem_ct_sha256,e.response_key_sha256,r.req_sha256,r.resp_sha256].every(digest))
    invalid("encryption");
  if (fingerprint && fingerprint !== e.request_blob_sha256) invalid("mismatch");
  return { id:r.receipt_id, served:r.served_at, model:r.model, matched:Boolean(fingerprint),
    scheme:e.scheme, responseHash:r.resp_sha256, requestHash:e.request_blob_sha256 };
}
