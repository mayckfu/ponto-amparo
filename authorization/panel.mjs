import { authenticateTechnician } from './technician-login.mjs';
import { createTechnicianInvite, redeemTechnicianInvite } from './technician-invite.mjs';
import { createPasswordVerifier, opaqueTokenDigest, verifyPassword } from './credentials.mjs';
import { ticketForRegisteredDevice } from './registered-device.mjs';
import { acceptDeviceEnrollment, beginDeviceEnrollment, getDeviceEnrollment } from './device-enrollment.mjs';

const files = {
  '/': ['panel.html', 'text/html; charset=utf-8'],
  '/panel.js': ['panel.js', 'text/javascript; charset=utf-8'],
  '/panel.css': ['panel.css', 'text/css; charset=utf-8'],
};
const cookieName = '__Host-sms-ti';
const headers = {
  'Cache-Control': 'no-store',
  'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
};
const json = (value, status = 200, extra = {}) => new Response(JSON.stringify(value), {
  status, headers: { ...headers, ...extra, 'Content-Type': 'application/json' },
});

function readSession(request, secret) {
  const cookie = request.headers.get('Cookie')?.split(';').map(s => s.trim())
    .find(s => s.startsWith(cookieName + '='));
  return opaqueTokenDigest(secret, 'session', cookie?.slice(cookieName.length + 1));
}

async function readJson(request) {
  if (request.headers.get('Content-Type')?.split(';')[0] !== 'application/json') return null;
  if (!request.body || Number(request.headers.get('Content-Length')) > 4096) return null;
  const reader = request.body.getReader();
  let total = 0;
  const chunks = [];
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > 4096) { await reader.cancel(); return null; }
      chunks.push(value);
    }
    const body = JSON.parse(new TextDecoder().decode(await new Blob(chunks).arrayBuffer()));
    return body && typeof body === 'object' && !Array.isArray(body) ? body : null;
  } catch {
    return null;
  } finally {
    reader.releaseLock();
  }
}

export function createPanel(db, settings) {
  const origin = new URL(settings.origin).origin;
  return async function panel(request, sourceAddress, now = Math.floor(Date.now() / 1000)) {
    const url = new URL(request.url);
    let body;
    try {
      if (request.method === 'GET' && Object.hasOwn(files, url.pathname)) {
        const [file, type] = files[url.pathname];
        const response = settings.serveStatic && await settings.serveStatic(request, file);
        if (!response?.ok) return new Response(null, { status: 404 });
        return new Response(response.body, { headers: { ...headers, 'Content-Type': type } });
      }
      if (request.method === 'POST' && url.pathname === '/api/device-enrollment/info') {
        const input = await readJson(request);
        const details = input && await getDeviceEnrollment(db, input.token, now);
        return details ? json(details) : json({ error: 'Cadastro não disponível.' }, 403);
      }
      if (request.method === 'POST' && url.pathname === '/api/device-enrollment/approve') {
        const signed = await readJson(request);
        if (!signed) return json({ error: 'Confirmação inválida.' }, 400);
        const approved = await acceptDeviceEnrollment(db, signed, now);
        return approved ? json({ ok: true }, 201) : json({ error: 'Confirmação recusada.' }, 403);
      }
      if (request.method === 'POST') {
        if (request.headers.get('Origin') !== origin) return json({ error: 'Origem inválida.' }, 403);
        body = await readJson(request);
        if (!body) return json({ error: 'Dados inválidos.' }, 400);
        if (url.pathname === '/api/login') {
          const session = await authenticateTechnician(db, settings, { ...body, sourceAddress }, now);
          if (!session) return json({ error: 'CPF ou senha inválidos, ou acesso indisponível.' }, 401);
          return json({ ok: true }, 200, {
            'Set-Cookie': cookieName + '=' + session.token + '; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=' + (session.expires - now),
          });
        }
        if (url.pathname === '/api/accept-invite') {
          if (typeof body.password !== 'string' || body.password.length === 0 ||
              new TextEncoder().encode(body.password).length > 256) {
            return json({ error: 'Digite uma senha. O campo aceita letras, números, espaços e símbolos.' }, 400);
          }
          const accepted = await redeemTechnicianInvite(db, settings.lookupSecret, settings.passwordSecret,
            body.cpf, body.password, body.token, now);
          return accepted ? json({ ok: true }, 201) : json({ error: 'Convite inválido ou expirado.' }, 400);
        }
      }
      const digest = readSession(request, settings.lookupSecret);
      if (!digest) return json({ error: 'Entre no painel.' }, 401);
      const account = await db.prepare(`
        SELECT a.account_subject, a.role FROM technician_sessions s
        JOIN support_accounts a ON a.account_subject = s.account_subject
        WHERE s.session_digest = ? AND s.expires_at > ?
          AND s.revoked_at IS NULL AND a.disabled_at IS NULL
      `).bind(digest, now).first();
      if (!account) return json({ error: 'Sessão indisponível. Entre novamente.' }, 401);
      if (request.method === 'GET' && url.pathname === '/api/me') {
        const devices = await db.prepare(`
          SELECT g.device_id FROM support_grants g JOIN support_devices d ON d.device_id = g.device_id
          WHERE g.account_subject = ? AND g.revoked_at IS NULL AND d.revoked_at IS NULL ORDER BY g.device_id
        `).bind(account.account_subject).all();
        return json({ role: account.role, devices: devices.results });
      }
      if (request.method === 'POST' && url.pathname === '/api/device-enrollment') {
        const enrollment = await beginDeviceEnrollment(db, digest, body, now);
        return enrollment ? json(enrollment, 201) : json({ error: 'Não foi possível iniciar o cadastro.' }, 403);
      }
      if (request.method === 'POST' && url.pathname === '/api/connections') {
        if (!settings.ticketSigningKey) return json({ error: 'Autorização de conexões indisponível.' }, 503);
        const field = /^[A-Za-z0-9_-]{43}$/;
        if (typeof body.device !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(body.device) ||
            typeof body.challenge !== 'string' || !field.test(body.challenge) ||
            typeof body.controllerKey !== 'string' || !field.test(body.controllerKey)) {
          return json({ error: 'Dados da conexão inválidos.' }, 400);
        }
        const ticket = await ticketForRegisteredDevice(db, settings.ticketSigningKey, digest, body, now);
        return ticket ? json({ ticket }, 201) : json({ error: 'Este PC não está autorizado para a sua conta.' }, 403);
      }
      if (request.method === 'POST' && url.pathname === '/api/password') {
        const existing = await db.prepare(
          'SELECT password_verifier FROM technician_credentials WHERE account_subject = ?'
        ).bind(account.account_subject).first();
        if (!existing || !await verifyPassword(settings.passwordSecret, body.current, existing.password_verifier)) {
          return json({ error: 'Senha atual incorreta.' }, 403);
        }
        let verifier;
        try { verifier = await createPasswordVerifier(settings.passwordSecret, body.password); }
        catch { return json({ error: 'Digite uma senha dentro do tamanho aceito.' }, 400); }
        const [changed] = await db.batch([
          db.prepare(`
            UPDATE technician_credentials SET password_verifier = ?, password_updated_at = ?
            WHERE account_subject = ? AND password_verifier = ?
              AND EXISTS (SELECT 1 FROM technician_sessions s WHERE s.session_digest = ?
                AND s.revoked_at IS NULL AND s.expires_at > ?)
          `).bind(verifier, now, account.account_subject, existing.password_verifier, digest, now),
          db.prepare(`
            UPDATE technician_sessions SET revoked_at = ?
            WHERE account_subject = ? AND revoked_at IS NULL
              AND EXISTS (SELECT 1 FROM technician_credentials c
                WHERE c.account_subject = ? AND c.password_verifier = ?)
          `).bind(now, account.account_subject, account.account_subject, verifier),
        ]);
        if (changed.meta.changes !== 1) return json({ error: 'Entre novamente para trocar a senha.' }, 409);
        return json({ ok: true }, 200, {
          'Set-Cookie': cookieName + '=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0',
        });
      }
      if (request.method === 'POST' && url.pathname === '/api/logout') {
        await db.prepare('UPDATE technician_sessions SET revoked_at = ? WHERE session_digest = ?')
          .bind(now, digest).run();
        return json({ ok: true }, 200, {
          'Set-Cookie': cookieName + '=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0',
        });
      }
      if (request.method === 'POST' && url.pathname === '/api/invites') {
        if (account.role !== 'administrator') return json({ error: 'Apenas administradores podem convidar.' }, 403);
        const invite = await createTechnicianInvite(db, settings.lookupSecret, digest, body.cpf, now);
        return invite ? json(invite, 201) : json({ error: 'Não foi possível criar o convite.' }, 400);
      }
      return json({ error: 'Página não encontrada.' }, 404);
    } catch {
      return json({ error: 'O painel não conseguiu concluir a solicitação.' }, 500);
    }
  };
}
