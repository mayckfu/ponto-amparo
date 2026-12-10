const encoder = new TextEncoder();
export function enrollmentProofMessage({ token, device, account, expires }) {
  return encoder.encode(JSON.stringify(['sms-lagarto:approve-enrollment:v1', token, device, account, expires]));
}

function fromBase64(value, length) {
  if (typeof value !== 'string' || value.length !== Math.ceil(length * 8 / 6) || !/^[A-Za-z0-9_-]+$/.test(value)) return null;
  const bytes = Buffer.from(value, 'base64url');
  return bytes.length === length && bytes.toString('base64url') === value ? bytes : null;
}

export async function beginDeviceEnrollment(db, sessionDigest, request, now) {
  const key = fromBase64(request.devicePublicKey, 32);
  const device = request.device;
  if (!key || typeof device !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(device) ||
      !Number.isSafeInteger(now)) return null;
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  const token = Buffer.from(bytes).toString('base64url');
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  const expires = now + 300;
  const row = await db.prepare(`
    INSERT INTO enrollment_challenges
      (challenge_hash, device_id, device_public_key, account_subject, expires_at)
    SELECT ?, ?, ?, a.account_subject, ?
    FROM technician_sessions s JOIN support_accounts a ON a.account_subject = s.account_subject
    WHERE s.session_digest = ? AND s.expires_at > ?
      AND s.revoked_at IS NULL AND a.disabled_at IS NULL
      AND NOT EXISTS (
        SELECT 1 FROM support_devices d
        WHERE d.device_id = ? AND (d.public_key <> ? OR d.revoked_at IS NOT NULL)
      )
    AND NOT EXISTS (SELECT 1 FROM support_devices d WHERE d.public_key = ? AND d.device_id <> ?)
    RETURNING account_subject
  `).bind(hash, device, key, expires, sessionDigest, now, device, key, key, device).first();
  return row ? { token, device, account: row.account_subject, expires } : null;
}

export async function getDeviceEnrollment(db, token, now) {
  const bytes = fromBase64(token, 32);
  if (!bytes || !Number.isSafeInteger(now)) return null;
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  const row = await db.prepare(`
    SELECT c.device_id, c.device_public_key, c.account_subject, c.expires_at
    FROM enrollment_challenges c JOIN support_accounts a USING (account_subject)
    WHERE c.challenge_hash = ? AND c.expires_at > ?
      AND c.consumed_at IS NULL AND a.disabled_at IS NULL
  `).bind(hash, now).first();
  return row ? {
    device: row.device_id, devicePublicKey: Buffer.from(row.device_public_key).toString('base64url'),
    account: row.account_subject, expires: row.expires_at,
  } : null;
}

export async function acceptDeviceEnrollment(db, request, now) {
  const token = fromBase64(request.token, 32);
  const signature = fromBase64(request.signature, 64);
  if (!token || !signature || !Number.isSafeInteger(now)) return false;
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', token));
  const pending = await db.prepare(`
    SELECT c.device_id, c.device_public_key, c.account_subject, c.expires_at
    FROM enrollment_challenges c JOIN support_accounts a USING (account_subject)
    WHERE c.challenge_hash = ? AND c.expires_at > ?
      AND c.consumed_at IS NULL AND a.disabled_at IS NULL
  `).bind(hash, now).first();
  if (!pending) return false;

  const key = await crypto.subtle.importKey('raw', new Uint8Array(pending.device_public_key), 'Ed25519', false, ['verify']);
  const proof = enrollmentProofMessage({
    token: request.token, device: pending.device_id, account: pending.account_subject, expires: pending.expires_at,
  });
  if (!await crypto.subtle.verify('Ed25519', key, signature, proof)) return false;

  const receipt = crypto.randomUUID();
  const [consumed] = await db.batch([
    db.prepare(`
      UPDATE enrollment_challenges SET consumed_at = ?, consumption_receipt = ?
      WHERE challenge_hash = ? AND expires_at > ? AND consumed_at IS NULL
        AND account_subject IN (SELECT account_subject FROM support_accounts WHERE disabled_at IS NULL)
        AND NOT EXISTS (
          SELECT 1 FROM support_devices d WHERE d.device_id = enrollment_challenges.device_id
            AND (d.public_key <> enrollment_challenges.device_public_key OR d.revoked_at IS NOT NULL)
        )
        AND NOT EXISTS (
          SELECT 1 FROM support_devices d WHERE d.public_key = enrollment_challenges.device_public_key
            AND d.device_id <> enrollment_challenges.device_id
        )
    `).bind(now, receipt, hash, now),
    db.prepare(`
      INSERT INTO support_devices (device_id, public_key, registered_at)
      SELECT device_id, device_public_key, ? FROM enrollment_challenges WHERE consumption_receipt = ?
      ON CONFLICT(device_id) DO NOTHING
    `).bind(now, receipt),
    db.prepare(`
      INSERT INTO support_grants (device_id, account_subject, authorized_at)
      SELECT c.device_id, a.account_subject, ?
      FROM enrollment_challenges c CROSS JOIN support_accounts a
      WHERE c.consumption_receipt = ? AND a.disabled_at IS NULL
      ON CONFLICT(device_id, account_subject) DO UPDATE SET authorized_at = excluded.authorized_at, revoked_at = NULL
    `).bind(now, receipt),
  ]);
  return consumed.meta.changes === 1;
}
