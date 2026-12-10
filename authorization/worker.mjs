import { timingSafeEqual } from 'node:crypto';
import { createPanel } from './panel.mjs';
import { createPasswordVerifier, cpfLookup } from './credentials.mjs';

function secret(env, name) {
  const bytes = Buffer.from(env[name] ?? '', 'base64url');
  if (bytes.length !== 32) throw new Error('Worker secret missing');
  return bytes;
}

function matchesToken(request, expected) {
  const auth = request.headers.get('Authorization');
  if (!auth?.startsWith('Bearer ') || typeof expected !== 'string') return false;
  const incoming = Buffer.from(auth.slice(7));
  const target = Buffer.from(expected);
  return incoming.length === target.length && target.length === 43 && timingSafeEqual(incoming, target);
}

async function bootstrapAdmin(env, request, lookupSecret, passwordSecret) {
  if (!matchesToken(request, env.SMS_BOOTSTRAP_TOKEN)) return new Response(null, { status: 404 });
  if (request.headers.get('Content-Type')?.split(';')[0] !== 'application/json') return new Response(null, { status: 400 });
  const raw = await request.text();
  if (raw.length > 1024) return new Response(null, { status: 400 });
  let data;
  try { data = JSON.parse(raw); } catch { return new Response(null, { status: 400 }); }
  const cpf = cpfLookup(lookupSecret, data?.cpf);
  if (!cpf) return new Response(null, { status: 400 });
  let verifier;
  try { verifier = await createPasswordVerifier(passwordSecret, data.password); }
  catch { return new Response(null, { status: 400 }); }
  const account = crypto.randomUUID();
  const now = Math.floor(Date.now() / 1000);
  const [, credential] = await env.AUTH_DB.batch([
    env.AUTH_DB.prepare(`
      INSERT INTO support_accounts (account_subject, allowed_at, role)
      SELECT ?, ?, 'administrator'
      WHERE NOT EXISTS (SELECT 1 FROM support_accounts WHERE role = 'administrator')
    `).bind(account, now),
    env.AUTH_DB.prepare(`
      INSERT INTO technician_credentials (account_subject, cpf_lookup, password_verifier, password_updated_at)
      SELECT account_subject, ?, ?, ? FROM support_accounts WHERE account_subject = ?
    `).bind(cpf, verifier, now, account),
  ]);
  return new Response(null, { status: credential.meta.changes === 1 ? 201 : 409 });
}

let cachedSigningKey;
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      const lookupSecret = secret(env, 'SMS_LOOKUP_KEY');
      const passwordSecret = secret(env, 'SMS_PASSWORD_KEY');
      if (url.pathname === '/api/bootstrap' && request.method === 'POST') {
        return await bootstrapAdmin(env, request, lookupSecret, passwordSecret);
      }
      cachedSigningKey ??= crypto.subtle.importKey('pkcs8',
        Buffer.from(env.SMS_SIGNING_KEY, 'base64url'), 'Ed25519', false, ['sign']);
      const panel = createPanel(env.AUTH_DB, {
        origin: url.origin, lookupSecret, passwordSecret, dummyVerifier: env.SMS_DUMMY_VERIFIER,
        ticketSigningKey: await cachedSigningKey,
        serveStatic: (request, file) => env.ASSETS.fetch(new Request(new URL('/' + file, request.url))),
      });
      return await panel(request, request.headers.get('CF-Connecting-IP'));
    } catch {
      return new Response('Serviço indisponível.', { status: 503, headers: { 'Cache-Control': 'no-store' } });
    }
  },
};
