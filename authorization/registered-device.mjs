import { issueSessionTicket } from './session-ticket.mjs';

export async function ticketForRegisteredDevice(db, signingKey, sessionDigest, request, now) {
  const { device, challenge, controllerKey } = request;
  const grant = await db.prepare(`
    SELECT g.account_subject
    FROM technician_sessions AS s
    JOIN support_accounts AS a ON a.account_subject = s.account_subject
    JOIN support_grants AS g ON g.account_subject = s.account_subject
    JOIN support_devices AS d ON d.device_id = g.device_id
    WHERE s.session_digest = ? AND g.device_id = ?
      AND s.expires_at > ? AND s.revoked_at IS NULL
      AND a.disabled_at IS NULL AND g.revoked_at IS NULL AND d.revoked_at IS NULL
  `).bind(sessionDigest, device, now).first();
  if (!grant) return null;
  return issueSessionTicket(signingKey, { account: grant.account_subject, device, challenge, controllerKey }, now);
}
