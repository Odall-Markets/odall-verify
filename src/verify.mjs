// The network supplies evidence. Only local policy supplies expected measurements.
import {createHash, randomBytes} from 'node:crypto';
import {verifyQuote, verifyReportBinding, verifyComposeMeasurement} from '@phala/aci-verifier';
import {quoteIsDebug} from '@trishool/verify/src/debug.mjs';
import {osOfQuote} from '@trishool/verify/src/release.mjs';
import {imagesOfCompose} from '@trishool/verify/src/verify.mjs';
import {readPreLaunch} from '@trishool/verify/src/compose.mjs';
import {checkKeyCustody} from '@trishool/verify/src/custody.mjs';
import {checkFreshGpu} from '@trishool/verify/src/gpu.mjs';
import {formatProblem, reportDataOf} from '@trishool/verify/src/receipt.mjs';
import {cardKey, keyIdOf} from '@trishool/verify/src/mlkem/scheme.mjs';
import {verifyReceipt} from './receipt.mjs';
import {root} from './weights.mjs';
import policy from '../policy.json' with {type:'json'};

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const hex = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const engine = release => release.images.find(i => i.dockerfile === 'image/engine.Dockerfile').ref.split('@')[1];
const signingID = bytes => 'ed25519:' + sha(bytes).slice(0,32);
export class Rejected extends Error {}
function requireProof(condition, message) {
  if (!condition) throw new Rejected(message);
}

async function get(path, token) {
  const response = await fetch('https://api.trishool.ai/v1/' + path, {
    headers: token ? {Authorization:'Bearer ' + token} : {},
    signal:AbortSignal.timeout(90000), redirect:'error', cache:'no-store'
  });
  requireProof(response.ok, 'Evidence unavailable (HTTP ' + response.status + ')');
  const chunks = [];
  let n = 0;
  for await (const chunk of response.body) {
    n += chunk.length;
    requireProof(n <= 8 * 1024 * 1024, 'Evidence too large');
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

export function checkMeasurements(quote, compose, measured, historical = false) {
  requireProof(/^0400[0-9a-f]+$/.test(quote) && quoteIsDebug(quote) === false, 'Unsupported or debug TDX quote');
  const release = policy.releases.find(r => r.compose === measured);
  requireProof(release && (historical || release === policy.releases[0]) &&
    sha(compose) === measured, 'Unreviewed software release');
  const os = osOfQuote(quote);
  requireProof(Object.keys(release.os).length === 4 && Object.entries(release.os).every(
    ([name,value]) => os[name] === value), 'Boot measurements differ');
  const refs = imagesOfCompose(compose);
  requireProof(readPreLaunch(compose)?.length === 0 && refs.length === 3 &&
    release.images.length === 3 && release.images.every(i => refs.includes(i.ref)), 'Image or launch policy mismatch');
  return release;
}

async function hardware(report, historical, pass) {
  const quote = await verifyQuote(report);
  requireProof(quote.ok && quote.status === 'UpToDate', 'TDX quote, collateral, TCB or report data rejected');
  const measurement = await verifyComposeMeasurement(report);
  requireProof(measurement.ok, 'RTMR3 event log or compose measurement rejected');
  const evidence = report.attestation.evidence;
  const release = checkMeasurements(evidence.quote, evidence.app_compose, measurement.composeHash, historical);
  pass('Intel TDX · current TCB, debug disabled and report data verified');
  pass('Boot measurements, RTMR3, launch configuration and three image digests');
  const custody = await checkKeyCustody({report, offline:true, acceptRoots:[policy.kms]});
  requireProof(custody.status === 'pass', 'Measured key provider differs');
  pass('Measured KMS public root');
  return release;
}

export function publicBinding(id, stored) {
  const e = stored.evidence;
  const key = Buffer.from(stored.session_key, 'base64url');
  requireProof(hex(id) && id === stored.attestation_id && id === e.report_data &&
    key.length === 32 && key.toString('base64url') === stored.session_key &&
    typeof stored.nonce === 'string' && stored.nonce.length > 0 &&
    e.model_release_id === policy.modelRelease && e.engine?.release_id === 'compose' &&
    reportDataOf({nonce:stored.nonce, sessionKey:key, modelReleaseId:policy.modelRelease,
      engine:e.engine}) === id, 'Session key or model binding mismatch');
  const report = {attestation:{tee_type:'tdx', report_data:id, evidence:{
    quote:e.cpu.quote, event_log:JSON.stringify(e.cpu.event_log), app_compose:e.app_compose
  }}};
  return {report, key};
}

export async function verifyPublic({receipt, fingerprint, pass}) {
  let id, parsed;
  if (receipt !== undefined) {
    parsed = JSON.parse(receipt);
    requireProof(!formatProblem(parsed), 'Malformed receipt');
    id = parsed.box.attestation_id;
  } else {
    const list = await get('public/attestations');
    const box = list.boxes.find(b => b.box_id === policy.box && b.serving_now && b.model_id === policy.model);
    id = box?.attestation?.attestation_id;
  }
  requireProof(hex(id), 'Missing or malformed attestation ID');
  const [record, stored] = await Promise.all([get('attestations/' + id), get('attestations/' + id + '/evidence')]);
  const {report,key} = publicBinding(id,stored);
  const release = await hardware(report, !!parsed, pass);
  const e = stored.evidence;
  requireProof(e.engine.digest === engine(release) && e.break_glass === false &&
    record.attestation_id === id && record.box_id === policy.box &&
    record.model_release_id === policy.modelRelease && record.session_key_id === signingID(key) &&
    record.session_key === stored.session_key && record.verdict === 'pass', 'Release or admission mismatch');
  const start = Date.parse(record.checked_at);
  const end = record.revoked_at == null ? Date.now() : Math.min(Date.now(),Date.parse(record.revoked_at)-1);
  requireProof(Number.isFinite(start) && start <= end && (parsed || record.revoked_at == null), 'Invalid admission window');
  pass('Ed25519 signing key, model release and engine bound to TDX report data');
  requireProof(e.weight_hashes.manifest_hash === release.manifest &&
    root(Object.entries(e.weight_hashes.files)) === policy.weights, 'Weight metadata mismatch');
  pass('Published weight file hashes match the pinned Merkle root');
  if (parsed) {
    requireProof(parsed.model === policy.model || (release.legacyReceiptModel &&
      parsed.model === release.legacyReceiptModel), 'Unexpected receipt model');
    await verifyReceipt(receipt, fingerprint, {...policy,...release, start, end,
      key:key.toString('hex'), attestation:id});
    pass('Signed, sealed completion receipt and recorded admission window');
    if (fingerprint) pass('Saved encrypted request fingerprint');
  }
  return {release, attestation:id, signingKeyId:signingID(key), requestMatched:Boolean(fingerprint)};
}

export async function bindKeys(report, nonce, release, expected) {
  const binding = await verifyReportBinding(report,nonce);
  requireProof(hex(nonce) && binding.ok, 'Nonce, workload keyset digest or validity rejected');
  const k = binding.keyset;
  const s = k.subject;
  requireProof(s.replica === policy.box && s.release === release.release &&
    s.engine.digest === engine(release) && s.manifest_hash === release.manifest &&
    s.model_release_id === policy.modelRelease, 'Workload identity differs');
  const [kem] = k.e2ee_public_keys;
  const [sign] = k.receipt_signing_keys;
  requireProof(k.e2ee_public_keys.length === 1 && kem.algo === 'mlkem768' &&
    kem.public_key === k.e2e_key && kem.key_id === await keyIdOf(cardKey(kem.public_key)) &&
    k.receipt_signing_keys.length === 1 && sign.algo === 'ed25519' && hex(sign.public_key) &&
    sign.key_id === signingID(Buffer.from(sign.public_key,'hex')), 'Ambiguous or invalid key identity');
  const encryptionKeySha256 = sha(cardKey(kem.public_key));
  requireProof(expected === undefined || expected === encryptionKeySha256, 'Expected encryption key differs');
  return {keysetDigest:binding.workloadKeysetDigest, signingKeyId:sign.key_id,
    encryptionKeySha256, expires:k.not_after};
}

export function matchSession(session, report, now = Date.now()) {
  const k = report.attestation.workload_keyset;
  const same = (a,b) => a?.algo === b.algo && a.key_id === b.key_id && a.public_key === b.public_key;
  requireProof(same(session.key,k.e2ee_public_keys[0]) && session.signers?.length === 1 &&
    same(session.signers[0],k.receipt_signing_keys[0]) && session.digest === report.workload_keyset_digest &&
    Number.isSafeInteger(session.expires) && session.expires > now && session.expires <= k.not_after * 1000,
    'Session keys, digest or expiry differ');
}

export async function verifyLive({token, expected, session, pass}) {
  requireProof(/^trsk_[A-Za-z0-9_-]+$/.test(token), 'A supplier key file is required for a fresh challenge');
  const nonce = randomBytes(32).toString('hex');
  const started = performance.now();
  const report = await get('aci/attestation?model=' + policy.model + '&nonce=' + nonce + '&gpu=fresh',token);
  const release = await hardware(report, false, pass);
  const keys = await bindKeys(report, nonce, release, expected);
  pass('Fresh challenge bound to the ML-KEM-768 and Ed25519 keys and model manifest');
  const list = await get('public/attestations');
  const box = list.boxes.find(b => b.box_id === policy.box && b.model_id === policy.model && b.serving_now);
  requireProof(box?.attestation?.session_key_id === keys.signingKeyId &&
    box.attestation.keys?.e2e_key_sha256 === keys.encryptionKeySha256, 'Current session differs');
  const gpu = await checkFreshGpu({report, nonce, keysetDigest:keys.keysetDigest, publishedGpu:box.attestation.gpu});
  requireProof(gpu.status === 'pass' && gpu.evidence.gpus?.length === 4, 'NVIDIA GPU challenge rejected');
  requireProof(performance.now()-started < 180000 && keys.expires * 1000 > Date.now(), 'Challenge expired');
  pass('Fresh GPU evidence · four NVIDIA devices');
  if (session !== undefined) {
    matchSession(session, report);
    pass('Local Odall session matches the attested keys, digest and validity');
  }
  return {release, nonce, ...keys};
}
