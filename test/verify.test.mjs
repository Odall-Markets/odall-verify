import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {computeKeysetDigest, computeReportData, jcsBytes} from '@phala/aci-verifier';
import {reportDataOf} from '@trishool/verify/src/receipt.mjs';
import {verifyReceipt} from '../src/receipt.mjs';
import {bindKeys, publicBinding, checkMeasurements, matchSession} from '../src/verify.mjs';
import {guard, summarize} from '../src/source.mjs';
import {root} from '../src/weights.mjs';
import policy from '../policy.json' with {type:'json'};

const sha = data => createHash('sha256').update(data).digest('hex');
const release = policy.releases[0];
const engine = {digest:release.images[1].ref.split('@')[1],release_id:'compose'};
const nonce = 'f'.repeat(64);
const {privateKey, publicKey} = generateKeyPairSync('ed25519');
const raw = publicKey.export({format:'der',type:'spki'}).subarray(-32);
const signer = {algo:'ed25519',key_id:'ed25519:' + sha(raw).slice(0,32),public_key:raw.toString('hex')};
const bytes = Buffer.alloc(1184,23);
const kem = {algo:'mlkem768', key_id:'mlkem768:' + sha(bytes).slice(0,32),public_key:bytes.toString('base64url')};
const k = {e2ee_public_keys:[kem], e2e_key:kem.public_key, receipt_signing_keys:[signer],
  not_after:Math.floor(Date.now()/1000)+600, subject:{engine, replica:policy.box,
    release:release.release, model_release_id:policy.modelRelease, manifest_hash:release.manifest}};
async function fixture(keyset = k) {
  const digest = await computeKeysetDigest(keyset);
  return {api_version:'aci/1', workload_keyset_digest:digest, attestation:{
    workload_keyset:structuredClone(keyset), report_data:await computeReportData(digest,nonce)}};
}

test('live binding requires the caller nonce, the full digest and the expected encryption key',async()=>{
  const report = await fixture();
  assert.equal((await bindKeys(report,nonce,release,sha(bytes))).signingKeyId,signer.key_id);
  await assert.rejects(bindKeys(report,'b'.repeat(64),release));
  await assert.rejects(bindKeys(report,nonce,release,sha('different key')));
  report.attestation.workload_keyset.subject.replica = 'another';
  await assert.rejects(bindKeys(report,nonce,release));
});

test('a consistent digest cannot override model, expiry or key policy',async()=>{
  for (const delta of [
    {not_after:1}, {subject:{...k.subject,release:'unknown'}},
    {subject:{...k.subject,manifest_hash:sha('changed')}}, {subject:{...k.subject,engine:{digest:'other'}}},
    {e2ee_public_keys:[kem,kem]}, {e2ee_public_keys:[{...kem,key_id:'other'}]},
    {receipt_signing_keys:[{...signer,public_key:sha('other')}]}
  ]) await assert.rejects(bindKeys(await fixture({...k,...delta}),nonce,release));
});

test('buyer session must agree with verified keys, digest and lifetime',async()=>{
  const report = await fixture();
  const session = {key:kem,signers:[signer],digest:report.workload_keyset_digest,expires:Date.now()+60000};
  matchSession(session,report);
  for (const delta of [{key:{...kem,public_key:'changed'}},{signers:[]},{expires:0},
    {expires:k.not_after*1000+1},{digest:'other'}]) assert.throws(()=>matchSession({...session,...delta},report));
});

test('published evidence binds the signing key and engine to the requested identifier',()=>{
  const id = reportDataOf({nonce,sessionKey:raw,modelReleaseId:policy.modelRelease,engine});
  const stored = {session_key:raw.toString('base64url'),nonce,attestation_id:id,
    evidence:{cpu:{},engine,model_release_id:policy.modelRelease,report_data:id}};
  assert.deepEqual(publicBinding(id,stored).key,raw);
  assert.throws(()=>publicBinding(id,{...stored,nonce:'x'}));
  assert.throws(()=>publicBinding(id,{...stored,session_key:Buffer.alloc(32).toString('base64url')}));
  assert.throws(()=>publicBinding(id,{...stored,evidence:{...stored.evidence,engine:{...engine,digest:'other'}}}));
});

test('unknown compose and debug mode fail even with a pinned compose label',()=>{
  const quote = Buffer.alloc(600);
  quote[0]=4;
  assert.throws(()=>checkMeasurements(quote.toString('hex'),'{}',release.compose),/Unreviewed/);
  quote[168]=1;
  assert.throws(()=>checkMeasurements(quote.toString('hex'),'{}',release.compose),/debug/);
});

test('changed source, commit, unexplained files and new executable patches fail closed',async()=>{
  const spec = release.images[0];
  const result = {image:spec.ref,digest:spec.ref.split('@')[1],status:'pass',base:{same:true},
    commit:spec.commit,dockerfile:spec.dockerfile,layers:[{counts:{same:1,explained:2,missing:0,differs:0,unexplained:0}}]};
  assert.equal(summarize(spec,result).byteCompared,1);
  for (const delta of [{status:'fail'},{base:{same:false}},{commit:'other'},{digest:'wrong'},{layers:[]}])
    assert.throws(()=>summarize(spec,{...result,...delta}));
  result.layers[0].counts.unexplained = 1;
  assert.throws(()=>summarize(spec,result));
  const source = guard({file:async()=>Buffer.from('different patch')});
  await assert.rejects(source.file(spec.commit,'image/patch_glm_loop_nvfp4.py'));
});

test('weight root is order independent and rejects duplicate names',()=>{
  const a = ['a',sha('A')], b = ['b',sha('B')];
  assert.equal(root([a,b]),root([b,a]));
  assert.notEqual(root([a,b]),root([a]));
  assert.throws(()=>root([a,a]));
});

function sampleReceipt(h){
  const r = {v:2,kind:'trishool-receipt',box:{attestation_id:h,server_id:policy.box,box_release_id:release.release},
    session_id:'sha256:'+h,key_id:signer.key_id,times:{received_at:11,first_token_at:12,finished_at:20},served_at:20,
    model:policy.model,model_release_id:policy.modelRelease,weights_root:policy.weights,weights_manifest_hash:'sha256:'+release.manifest,
    status:200,method:'POST',outcome:'completed',finish_reason:'stop',receipt_id:'rcpt-0123456789',
    endpoint:'/v1/e2e/chat/completions',served:{sealed:true,trust:'hardware'},req_sha256:h,resp_sha256:h,
    e2ee:{response_sealed:true,scheme:'mlkem768-hkdf-sha256-chacha20poly1305-gzip',e2ee_key_id:kem.key_id,
      request_blob_sha256:h,kem_ct_sha256:h,response_key_sha256:h}};
  return r;
}

test('valid signed receipt, modified receipt, wrong request, expiry and ambiguous JSON',async()=>{
  const h = sha('fixture'), r=sampleReceipt(h);
  const pin = {...policy,...release,attestation:h,key:signer.public_key,start:10,end:40};
  r.signature = sign(null,jcsBytes(r),privateKey).toString('base64url');
  const text = JSON.stringify(r);
  assert.equal((await verifyReceipt(text,h,pin)).matched,true);
  await assert.rejects(verifyReceipt(text,sha('other'),pin));
  await assert.rejects(verifyReceipt(text,h,{...pin,end:18}));
  await assert.rejects(verifyReceipt(text.replace('completed','interrupted'),h,pin));
  await assert.rejects(verifyReceipt('{"v":2,'+text.slice(1),h,pin));
});

test('invalid CLI inputs fail without exposing file names or key values',()=>{
  for (const args of [['live','--key','secret-value'],['public','--key-file','secret-value'],
    ['receipt','secret-value'],['public','--source','--source'],['live']]) {
    const r = spawnSync(process.execPath,['src/cli.mjs',...args,'--json'],{encoding:'utf8',cwd:new URL('../',import.meta.url)});
    assert.equal(r.status,1);
    assert.equal(JSON.parse(r.stdout).ok,false);
    assert.doesNotMatch(r.stdout+r.stderr,/secret-value/);
  }
});

test('buyer verification separates fixtures, checks the original challenge and rejects altered evidence', async()=>{
  const {buyerChallenge, verifyBuyerSession, verifyInlineReceipt}=await import('../src/verify.mjs');
  const challenge={...buyerChallenge(),nonce};
  const report=await fixture();
  report.attestation.tee_type='fixture';
  const session={synthetic:true,attestation:'fixture',attestation_id:report.attestation.report_data,
    key:kem,signers:[signer],nonce,model:policy.model,expires:Date.now()+120000,
    digest:report.workload_keyset_digest,evidence:{report,weights:{commit:policy.revision,
      manifest_hash:release.manifest,merkle_root:policy.weights}}};
  const verify=(s,c=challenge)=>verifyBuyerSession({session:s,challenge:c,fixture:true});
  const proof=await verify(session);
  assert.equal(proof.hardwareVerified,false);
  await assert.rejects(verifyBuyerSession({session,challenge}));
  await assert.rejects(verify(session,buyerChallenge()));
  await assert.rejects(verify(session,{...challenge,wall:challenge.wall-200000}));
  const other=buyerChallenge();
  await assert.rejects(verify({...session,nonce:other.nonce},other));
  for(const delta of [{expires:Date.now()+400000},{model:'other'},{attestation_id:sha('other')},
    {key:{...kem,key_id:'substitute'}},{signers:[]},{digest:'other'},
    {evidence:{report,weights:{...session.evidence.weights,commit:'other'}}}])
    await assert.rejects(verify({...session,...delta}));
  await assert.rejects(verifyInlineReceipt({text:'{}',fingerprint:nonce,session,proof:{...proof}}),/session mismatch/);
});

test('buyer transport accepts loopback only, never retries or downgrades',async t=>{
  const {attestBuyer}=await import('../src/buyer.mjs');
  const token='bm_'+'z'.repeat(43), base='http://127.0.0.1:9010/v1';
  const request=t.mock.method(globalThis,'fetch',async (url,init)=>{
    assert.equal(url,base+'/private/sessions');
    assert.equal(init.redirect,'error');
    const body=JSON.parse(init.body);
    assert.deepEqual(Object.keys(body).sort(),['model','nonce','synthetic']);
    assert.equal(body.synthetic,false);
    assert.match(body.nonce,/^[a-f0-9]{64}$/);
    return new Response('',{status:429});
  });
  await assert.rejects(attestBuyer({base:'https://example.org/v1',token}));
  await assert.rejects(attestBuyer({base,token:'wrong'}));
  await assert.rejects(attestBuyer({base,token}),/429/);
  assert.equal(request.mock.callCount(),1);
});

test('a missing v2 digest requires a second signature for that exact receipt and keyset',async()=>{
  const {buyerChallenge,verifyBuyerSession,verifyInlineReceipt}=await import('../src/verify.mjs');
  const report=await fixture();
  report.attestation.tee_type='fixture';
  const id=report.attestation.report_data, now=Date.now();
  const session={synthetic:true,attestation:'fixture',attestation_id:id,
    key:kem,signers:[signer],nonce,model:policy.model,expires:now+120000,
    digest:report.workload_keyset_digest,evidence:{report,weights:{commit:policy.revision,
      manifest_hash:release.manifest,merkle_root:policy.weights}}};
  const proof=await verifyBuyerSession({session,challenge:{...buyerChallenge(),nonce},fixture:true});
  const signed=(r,encoding)=>({...r,signature:sign(null,jcsBytes(r),privateKey).toString(encoding)});
  const r={...sampleReceipt(id),times:{received_at:now-3,first_token_at:now-2,finished_at:now},
    served_at:now,workload_keyset_digest:null};
  const args={session,proof,fingerprint:id,text:JSON.stringify(signed(r,'base64url'))};
  const a={api_version:'aci/1',receipt_id:r.receipt_id,key_id:signer.key_id,
    served_at:Math.floor((now-3)/1000),workload_keyset_digest:session.digest,
    method:r.method,model:r.model,endpoint:r.endpoint,event_log:[
      {type:'request.received',body_hash:'sha256:'+r.req_sha256},
      {type:'trishool.answer',answer_sha256:r.resp_sha256},
      {type:'trishool.box',server_id:r.box.server_id,attestation_id:id},
      {type:'trishool.receipt_v2',receipt_id:r.receipt_id,receipt_sha256:sha(jcsBytes(JSON.parse(args.text)))}]};
  for (const [i,k] of ['body_hash','answer_sha256','attestation_id','receipt_sha256'].entries()) {
    const different=structuredClone(a);
    different.event_log[i][k]='0'.repeat(64);
    await assert.rejects(verifyInlineReceipt({...args,audit:signed(different,'hex')}));
  }
  for (const events of [[],a.event_log.slice(1),[...a.event_log,a.event_log[0]]])
    await assert.rejects(verifyInlineReceipt({...args,audit:signed({...a,event_log:events},'hex')}));
  const audit=signed(a,'hex');
  assert.equal((await verifyInlineReceipt({...args,audit})).matched,true);
  await assert.rejects(verifyInlineReceipt(args));
  await assert.rejects(verifyInlineReceipt({...args,audit:{...audit,signature:'00'}}));
  await assert.rejects(verifyInlineReceipt({...args,audit:signed({...a,receipt_id:'rcpt-wrong123456'},'hex')}));
  await assert.rejects(verifyInlineReceipt({...args,audit:signed({...a,workload_keyset_digest:sha('other')},'hex')}));
  const wrong=signed({...r,workload_keyset_digest:sha('wrong')},'base64url');
  await assert.rejects(verifyInlineReceipt({...args,audit,text:JSON.stringify(wrong)}));
});
