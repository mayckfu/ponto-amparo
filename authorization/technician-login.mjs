import { createHmac } from 'node:crypto';
import { cpfLookup, newOpaqueToken, verifyPassword } from './credentials.mjs';

const windowSeconds = 900;
const sessionSeconds = 1800;

function loginBucket(secret, namespace, value) {
  return createHmac('sha256', secret).update('sms-lagarto:login:' + namespace + '\0').update(value).digest();
}

export async function authenticateTechnician(db, settings, request, now) {
  const { lookupSecret, passwordSecret, dummyVerifier } = settings;
  if (!(lookupSecret instanceof Uint8Array) || lookupSecret.byteLength < 32 ||
      typeof request.sourceAddress !== 'string' || !request.sourceAddress || !Number.isSafeInteger(now)) {
    return null;
  }
  const cpf = cpfLookup(lookupSecret, request.cpf);
  const sourceBucket = loginBucket(lookupSecret, 'ip', request.sourceAddress);
  const accountBucket = loginBucket(lookupSecret, 'account', cpf ?? 'invalid-cpf');
  const windowStart = now - (now % windowSeconds);
  const buckets = await db.batch([sourceBucket, accountBucket].map(bucket => db.prepare(`
    INSERT INTO technician_login_limits (bucket_digest, window_start, attempts)
    VALUES (?, ?, 1)
    ON CONFLICT (bucket_digest, window_start) DO UPDATE SET attempts = MIN(attempts + 1, 61)
    RETURNING attempts
  `).bind(bucket, windowStart)));
  if (buckets[0].results[0].attempts > 60 || buckets[1].results[0].attempts > 10) {
    return null;
  }
  const row = cpf && await db.prepare(`
    SELECT c.account_subject, c.password_verifier FROM technician_credentials c
    JOIN support_accounts a ON a.account_subject = c.account_subject
    WHERE c.cpf_lookup = ? AND a.disabled_at IS NULL
  `).bind(cpf).first();
  const verified = await verifyPassword(passwordSecret, request.password, row?.password_verifier ?? dummyVerifier);
  if (!verified || !row) return null;

  const { token, digest } = newOpaqueToken(lookupSecret, 'session');
  const expires = now + sessionSeconds;
  const result = await db.prepare(`
    INSERT INTO technician_sessions (session_digest, account_subject, expires_at)
    SELECT ?, account_subject, ? FROM support_accounts
    WHERE account_subject = ? AND disabled_at IS NULL
  `).bind(digest, expires, row.account_subject).run();
  return result.meta.changes === 1 ? { token, expires } : null;
}
