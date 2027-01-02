// No supplier credential, prompt, retry or wallet operation on this path.
import {buyerChallenge, verifyBuyerSession, Rejected} from './verify.mjs';
import policy from '../policy.json' with {type:'json'};

export async function attestBuyer({base, token, expected, pass}) {
  if (typeof base !== 'string' || !/^http:\/\/127\.0\.0\.1:[1-9][0-9]{0,4}\/v1$/.test(base) ||
      typeof token !== 'string' || !/^bm_[A-Za-z0-9_-]{43}$/.test(token))
    throw new Rejected('Local Odall endpoint and buyer key required');
  const challenge = buyerChallenge();
  const response = await fetch(base+'/private/sessions', {
    method:'POST', redirect:'error', cache:'no-store', signal:AbortSignal.timeout(165000),
    headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},
    body:JSON.stringify({synthetic:false,model:policy.model,nonce:challenge.nonce})
  });
  if (response.status !== 200) throw new Rejected('Buyer session unavailable (HTTP '+response.status+')');
  const chunks = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.length;
    if (size > 8*1024*1024) throw new Rejected('Buyer evidence too large');
    chunks.push(chunk);
  }
  const session = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  if (session.execution_enabled !== false || 'ticket' in session) throw new Rejected('Unexpected execution access');
  const proof = await verifyBuyerSession({session,challenge,expected,pass});
  return {session,proof};
}
