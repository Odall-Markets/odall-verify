// Reads an attestation ID only. Never pass a receipt, supplier secret or buyer key.
import {readFileSync} from 'node:fs';
import {historicalReview} from './verify.mjs';
try {
  const id = readFileSync(0,'utf8').trim();
  if (!/^[a-f0-9]{64}$/.test(id)) throw new Error('id');
  process.stdout.write(JSON.stringify(await historicalReview(id)));
} catch {
  process.stderr.write('No verified public review available.\n');
  process.exitCode=1;
}
