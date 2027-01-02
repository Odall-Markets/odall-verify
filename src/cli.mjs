#!/usr/bin/env node
import {parseArgs} from 'node:util';
import {openSync, closeSync, fstatSync, readFileSync, constants} from 'node:fs';
import {verifyPublic, verifyLive, Rejected} from './verify.mjs';
import {attestBuyer} from './buyer.mjs';
import {verifySource} from './source.mjs';
import policy from '../policy.json' with {type:'json'};

const help = `Odall Verify   /   Odall Private
  odall-verify public
  odall-verify buyer --base http://127.0.0.1:PORT/v1 --key-file PATH [--expect-key SHA256]
  odall-verify live --key-file PATH [--session PATH] [--expect-key SHA256]
  odall-verify receipt PATH [--fingerprint-file PATH]

  --source    Also compare all measured images to pinned source (Git and Python 3)
  --json      Emit one machine-readable result
  --help      Show these instructions

Public and receipt checks use published CPU evidence and the signing key.
Live adds a fresh CPU/GPU challenge and encryption key binding. No inference.
Buyer uses a local Odall buyer key. Live uses a supplier key. Use owner-only files. Never pass a secret as an argument.`;

function read(path, max, secret=false) {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NONBLOCK | constants.O_NOFOLLOW);
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > max || !st.size) throw new Rejected('Invalid file type or size');
    if (secret && (st.mode & 0o077)) throw new Rejected('Restrict the key file to its owner (chmod 600)');
    return readFileSync(fd, 'utf8');
  } finally { closeSync(fd); }
}

const args = process.argv.slice(2);
const json = args.includes('--json');
function output(value) { process.stdout.write(value + '\n'); }
function usage() { throw new Rejected('Invalid arguments. Run odall-verify --help'); }
const checks = [];
const pass = name => {
  checks.push(name);
  if (!json) output('  ✓  ' + name);
};

async function run() {
  let parsed;
  try {
    parsed = parseArgs({args, allowPositionals:true, options:{
      base:{type:'string'}, 'key-file':{type:'string'}, 'fingerprint-file':{type:'string'},
      'expect-key':{type:'string'}, session:{type:'string'},
      source:{type:'boolean'}, json:{type:'boolean'}, help:{type:'boolean'}
    },tokens:true});
  } catch { usage(); }
  const {values:v,positionals:[mode='public',file,...extra],tokens} = parsed;
  const fresh = mode === 'buyer' || mode === 'live';
  if (v.help) return output(help);
  if (tokens.filter(t=>t.kind==='option').length !== Object.keys(v).length ||
      !['public','buyer','live','receipt'].includes(mode) || extra.length ||
      ((file !== undefined) !== (mode === 'receipt')) ||
      (mode !== 'receipt' && 'fingerprint-file' in v) ||
      ((mode === 'buyer') !== ('base' in v)) ||
      (mode !== 'live' && 'session' in v) ||
      (!fresh && 'expect-key' in v) || (fresh !== ('key-file' in v)) ||
      ('expect-key' in v && !/^[a-f0-9]{64}$/.test(v['expect-key'])) ||
      Object.values(v).includes('')) usage();

  if (!json) output('\nOdall Verify   /   ' + policy.label + '   /   ' + mode + '\n');
  const fingerprint = v['fingerprint-file'] && read(v['fingerprint-file'],128).trim();
  if ('fingerprint-file' in v && !/^[a-f0-9]{64}$/.test(fingerprint))
    throw new Rejected('Invalid request fingerprint');
  async function compare(release) {
    let sources;
    try {
      sources = await verifySource(release, label => {
        if (!json) output('     Comparing ' + label + ' to pinned source…');
      });
    } catch { throw new Rejected('Source comparison incomplete or inconsistent. Check registry, Git and Python access.'); }
    pass('Three image histories, base layers, configuration and application files');
    if (!json) for (const item of sources) {
      output('     ' + item.dockerfile + '  ' + item.commit.slice(0,12) + '  ·  ' +
        item.byteCompared + ' byte-compared, ' + item.explained + ' explained by rules');
    }
    return sources;
  }
  // Compare the single authorized live release before starting the freshness clock.
  // The attestation must subsequently measure exactly this release.
  let sources;
  if (v.source && fresh) sources = await compare(policy.releases[0]);
  const proof = mode === 'buyer'
    ? (await attestBuyer({base:v.base,token:read(v['key-file'],512,true).trim(),expected:v['expect-key'],pass})).proof
    : mode === 'live'
    ? await verifyLive({token:read(v['key-file'],512,true).trim(), expected:v['expect-key'],
        session:v.session ? JSON.parse(read(v.session,65536)) : undefined, pass})
    : await verifyPublic({receipt:file && read(file,16384), fingerprint, pass});
  const {release,...details} = proof;
  if (v.source && !fresh) sources = await compare(release);
  if (fresh && release !== policy.releases[0]) throw new Rejected('Unexpected live release');
  const scope = fresh ? 'Fresh CPU, GPU and workload keys' :
    mode === 'receipt' ? 'Historical CPU evidence and signed receipt' : 'Published CPU evidence and signing key';
  const result = {ok:true, mode, scope, model:policy.model, release:release.release,
    compose:release.compose, ...details, sourceCompared:Boolean(sources), sources, checks};
  if (json) return output(JSON.stringify(result));
  output('\n  ' + release.release + '\n  Signing key  ' + details.signingKeyId);
  if (details.encryptionKeySha256) output('  Encryption key SHA-256  ' + details.encryptionKeySha256);
  if (!sources) output('  Image digests checked. Add --source for the full source comparison.');
  if (mode === 'receipt' && !fingerprint) output('  Request fingerprint was not supplied.');
  if (!fresh) output('  No fresh GPU or encryption key challenge in this mode.');
  output('\n  PASS   ' + scope + '\n');
}
try { await run(); }
catch (error) {
  const reason = error instanceof Rejected ? error.message : 'Evidence, input or signature could not be verified';
  if (json) output(JSON.stringify({ok:false, reason, checks}));
  else console.error('\n  UNVERIFIED   ' + reason);
  process.exitCode = 1;
}
