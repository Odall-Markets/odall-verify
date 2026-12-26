import {execFile} from 'node:child_process';
import {createHash} from 'node:crypto';
import {mkdtemp, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {promisify} from 'node:util';
import {checkImage} from '@trishool/verify/src/image/check.mjs';
import {createRegistry} from '@trishool/verify/src/image/registry.mjs';
import {gitSource} from '@trishool/verify/src/image/source.mjs';

const run = promisify(execFile);
const repo = 'https://github.com/TrishoolAI/trishool-miner.git';
const patches = {
  'image/patch_hidden_states_cpu.py': 'd738da4ac5eb7810f197c4400b937f5d8d2bc578b6b3c2220c795b35317ca60d',
  'image/patch_glm_loop_nvfp4.py': '7e75ba300683ff0a6d31d37bf365e1ef93fbbcd9563ff74b01621185617677ff'
};

// Only local policy selects code. The upstream image checker replays a Python
// build patch. Refuse new patch bytes even if an image and its metadata agree.
export function guard(source) {
  return {...source, async file(commit, path) {
    const bytes = await source.file(commit, path);
    if (bytes && /patch_(glm_loop_nvfp4|hidden_states_cpu)\.py$/.test(path) &&
        createHash('sha256').update(bytes).digest('hex') !== patches[path]) {
      throw Error('unreviewed patch');
    }
    return bytes;
  }};
}

export function summarize(spec, result) {
  if (result.status !== 'pass' || !result.base?.same || result.commit !== spec.commit ||
      result.image !== spec.ref || result.digest !== spec.ref.split('@')[1] ||
      result.dockerfile !== spec.dockerfile || !result.layers?.length) throw Error('source mismatch');
  const sum = key => result.layers.reduce((n, layer) => {
    const count = layer.counts[key];
    if (!Number.isSafeInteger(count) || count < 0) throw Error('missing file comparison');
    return n + count;
  }, 0);
  if (sum('missing') || sum('differs') || sum('unexplained')) throw Error('unexplained files');
  return {image:spec.ref, commit:spec.commit, dockerfile:spec.dockerfile,
    base:result.base.ref, byteCompared:sum('same'), explained:sum('explained')};
}

export async function verifySource(release, progress = () => {}) {
  const dir = await mkdtemp(join(tmpdir(), 'odall-verify-'));
  const git = (...args) => run('git', ['-C', dir, ...args], {timeout:120000,
    env:{...process.env, GIT_TERMINAL_PROMPT:'0', GIT_NO_REPLACE_OBJECTS:'1'}});
  try {
    await git('init', '--bare', '--quiet');
    await git('fetch', '--quiet', '--no-tags', '--depth=1', repo,
      ...new Set(release.images.map(i => i.commit)));
    const source = guard(gitSource(dir));
    const registry = createRegistry();
    const results = [];
    for (const spec of release.images) {
      progress(spec.dockerfile);
      const result = await checkImage({...spec, source, registry});
      results.push(summarize(spec, result));
    }
    return results;
  } finally {
    await rm(dir, {recursive:true, force:true});
  }
}
