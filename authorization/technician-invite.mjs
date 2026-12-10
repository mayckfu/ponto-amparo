import { randomUUID } from 'node:crypto';
import { cpfLookup, createPasswordVerifier, newOpaqueToken, opaqueTokenDigest } from './credentials.mjs';

export async function createTechnicianInvite(db, lookupSecret, sessionDigest, cpf, now) {
  const target = cpfLookup(lookupSecret, cpf);
  if (!target) return null;
  const invite = newOpaqueToken(lookupSecret, 'invite');
  const expires = now + 3600;
  const result = await db.prepare(`
    INSERT INTO technician_invites (token_hash, cpf_lookup, invited_by, expires_at)
    SELECT ?, ?, a.account_subject, ?
    FROM technician_sessions AS s
    JOIN support_accounts AS a ON a.account_subject = s.account_subject
    WHERE s.session_digest = ? AND s.expires_at > ? AND s.revoked_at IS NULL
      AND a.role = 'administrator' AND a.disabled_at IS NULL
      AND NOT EXISTS (SELECT 1 FROM technician_credentials WHERE cpf_lookup = ?)
  `).bind(invite.digest, target, expires, sessionDigest, now, target).run();
  return result.meta.changes === 1 ? { token: invite.token, expires } : null;
}

export async function redeemTechnicianInvite(db, lookupSecret, passwordSecret, cpf, password, token, now) {
  const target = cpfLookup(lookupSecret, cpf);
  const digest = opaqueTokenDigest(lookupSecret, 'invite', token);
  if (!target || !digest) return false;
  const match = await db.prepare(`
    SELECT 1 FROM technician_invites
    WHERE token_hash = ? AND cpf_lookup = ? AND expires_at > ?
      AND redeemed_at IS NULL AND revoked_at IS NULL
  `).bind(digest, target, now).first();
  if (!match) return false;
  const verifier = await createPasswordVerifier(passwordSecret, password);
  const subject = randomUUID();
  const [, , credential] = await db.batch([
    db.prepare(`
      UPDATE technician_invites SET redeemed_at = ?, redeemed_subject = ?
      WHERE token_hash = ? AND cpf_lookup = ? AND expires_at > ?
        AND redeemed_at IS NULL AND revoked_at IS NULL
        AND invited_by IN (
          SELECT account_subject FROM support_accounts
          WHERE role = 'administrator' AND disabled_at IS NULL
        )
        AND NOT EXISTS (SELECT 1 FROM technician_credentials WHERE cpf_lookup = ?)
    `).bind(now, subject, digest, target, now, target),
    db.prepare(`
      INSERT INTO support_accounts (account_subject, allowed_at, role)
      SELECT ?, ?, 'technician' FROM technician_invites WHERE redeemed_subject = ?
    `).bind(subject, now, subject),
    db.prepare(`
      INSERT INTO technician_credentials (account_subject, cpf_lookup, password_verifier, password_updated_at)
      SELECT ?, cpf_lookup, ?, ? FROM technician_invites WHERE redeemed_subject = ?
    `).bind(subject, verifier, now, subject),
    db.prepare(`
      INSERT INTO support_grants (device_id, account_subject, authorized_at)
      SELECT d.device_id, a.account_subject, ?
      FROM support_devices d JOIN support_accounts a ON a.account_subject = ?
      WHERE d.revoked_at IS NULL AND EXISTS (
        SELECT 1 FROM support_grants g WHERE g.device_id = d.device_id AND g.revoked_at IS NULL
      )
    `).bind(now, subject),
  ]);
  return credential.meta.changes === 1;
}
