// Reconstruct the declared file tree from public hashes. Model shards are not downloaded.
import { createHash } from 'node:crypto';

const sha = bytes => createHash('sha256').update(bytes).digest();

export function root(files) {
  if (!files.length || new Set(files.map(([name]) => name)).size !== files.length) throw new Error('file_set');
  let nodes = [...files].sort(([a],[b]) => Buffer.compare(Buffer.from(a), Buffer.from(b))).map(([name, digest]) => {
    if (!/^[a-f0-9]{64}$/.test(digest)) throw new Error('digest');
    return sha(Buffer.concat([Buffer.from('trishool-weights-v1\0' + name + '\0'), Buffer.from(digest, 'hex')]));
  });
  while (nodes.length > 1) {
    const next = [];
    for (let i=0; i<nodes.length; i+=2) {
      next.push(nodes[i+1] ? sha(Buffer.concat([nodes[i], nodes[i+1]])) : nodes[i]);
    }
    nodes = next;
  }
  return nodes[0].toString('hex');
}
