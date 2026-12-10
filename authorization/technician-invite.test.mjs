import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { createPasswordVerifier, newOpaqueToken, opaqueTokenDigest } from './credentials.mjs';
import { authenticateTechnician } from './technician-login.mjs';
import { readFileSync, readdirSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { createTechnicianInvite, redeemTechnicianInvite } from './technician-invite.mjs';
const sql = new DatabaseSync(':memory:');
sql.exec('PRAGMA foreign_keys = ON');
const migrations = new URL('./migrations/', import.meta.url);
for (const name of readdirSync(migrations).sort()) sql.exec(readFileSync(new URL(name, migrations), 'utf8'));
const db = {
  prepare(query) {
    return { bind(...params) {
      return {
        async first() { return sql.prepare(query).get(...params); },
        async all() { return { results: sql.prepare(query).all(...params) }; }, run() { return /RETURNING/.test(query) ? { results: sql.prepare(query).all(...params) } : { meta: { changes: sql.prepare(query).run(...params).changes } }; },
      };
    } };
  },
  async batch(statements) {
    sql.exec('BEGIN');
    try {
      const result = statements.map(statement => statement.run());
      sql.exec('COMMIT');
      return result;
    } catch (error) {
      sql.exec('ROLLBACK');
      throw error;
    }
  },
};
const now = 1000;
const lookup = randomBytes(32);
const password = randomBytes(32);
const adminSession = randomBytes(32);
const technicianSession = randomBytes(32);
sql.exec("INSERT INTO support_accounts (account_subject, role) VALUES ('admin', 'administrator'), ('existing', 'technician')");
const session = sql.prepare('INSERT INTO technician_sessions (session_digest,account_subject,expires_at) VALUES (?, ?, ?)');
session.run(adminSession,'admin',now+60);
session.run(technicianSession,'existing',now+60);
const cpf = '529.982.247-25';
const secret = 'somente-para-teste-local';
assert.equal(await createTechnicianInvite(db, lookup, technicianSession, cpf, now), null);
assert.equal(await createTechnicianInvite(db, lookup, adminSession, cpf, now+60), null);
const invite = await createTechnicianInvite(db, lookup, adminSession, cpf, now);
assert.ok(invite.token);
assert.equal(await redeemTechnicianInvite(db, lookup, password, cpf, secret, invite.token, invite.expires), false);
assert.equal(await redeemTechnicianInvite(db, lookup, password, '12345678909', secret, invite.token, now), false);
assert.equal(await redeemTechnicianInvite(db, lookup, password, cpf, secret, invite.token, now), true);
assert.equal(await redeemTechnicianInvite(db, lookup, password, cpf, secret, invite.token, now), false);
assert.equal(await createTechnicianInvite(db, lookup, adminSession, cpf, now), null);
assert.equal(sql.prepare('SELECT count(*) AS total FROM technician_credentials').get().total, 1);
console.log('Convite testado: apenas administrador, CPF correspondente, validade e uso único.');

const settings = { lookupSecret: lookup, passwordSecret: password, dummyVerifier: await createPasswordVerifier(password, 'sentinela-apenas-para-testes') };
const request = { cpf, password: secret, sourceAddress: '192.0.2.1' };
assert.equal(await authenticateTechnician(db, settings, {...request, password: 'senha-de-teste-invalida'}, now), null);
const authenticated = await authenticateTechnician(db, settings, request, now);
assert.ok(authenticated?.token);
const tokenDigest = opaqueTokenDigest(lookup,'session',authenticated.token);
assert.equal(sql.prepare('SELECT expires_at FROM technician_sessions WHERE session_digest = ?').get(tokenDigest).expires_at, authenticated.expires);
sql.exec("UPDATE support_accounts SET disabled_at=1001 WHERE role='technician'");
assert.equal(await authenticateTechnician(db, settings, request, now+1), null);
const exhausted = sql.prepare('SELECT MAX(attempts) AS top FROM technician_login_limits');
assert.ok(exhausted.get().top >= 3);
console.log('Login testado: erro de senha, sessão válida e conta desativada bloqueada.');
const { createPanel } = await import('./panel.mjs');
const origin = 'https://ti.example.invalid';
const app = createPanel(db, { ...settings, origin,
  serveStatic: async (_, file) => new Response(readFileSync(new URL('./ui/' + file, import.meta.url))),
});
const send = (path, body, cookie, from = origin) => app(new Request(origin + path, {
  method: body === undefined ? 'GET' : 'POST',
  headers: {
    ...(body === undefined ? {} : {'Content-Type': 'application/json', Origin: from}),
    ...(cookie ? { Cookie: cookie } : {}),
  },
  ...(body === undefined ? {} : { body: JSON.stringify(body) }),
}), '192.0.2.2', now + 2);

assert.match(await (await send('/')).text(), /Convidar técnico/);
assert.equal((await send('/api/me')).status, 401);
assert.equal((await send('/api/login', {cpf,password:secret}, null, 'https://other.invalid')).status, 403);
sql.exec("UPDATE support_accounts SET disabled_at = NULL WHERE role = 'technician'");
const loginResponse = await send('/api/login', { cpf, password: secret });
assert.equal(loginResponse.status, 200);
const techCookie = loginResponse.headers.get('set-cookie').split(';')[0];
assert.match(loginResponse.headers.get('set-cookie'), /Secure; HttpOnly; SameSite=Strict/);
assert.equal((await (await send('/api/me',undefined,techCookie)).json()).role, 'technician');
assert.equal((await send('/api/invites', {cpf:'12345678909'},techCookie)).status, 403);
const adminToken = newOpaqueToken(lookup,'session');
session.run(adminToken.digest,'admin',now+60);
const adminCookie = '__Host-sms-ti=' + adminToken.token;
const response = await send('/api/invites', {cpf:'12345678909'},adminCookie);
assert.equal(response.status, 201);
const { token: issued } = await response.json();
assert.equal((await send('/api/accept-invite',{cpf:'12345678909',password:secret,token:issued})).status,201);
assert.equal((await send('/api/accept-invite',{cpf:'12345678909',password:secret,token:issued})).status,400);
assert.equal((await send('/api/logout', {},techCookie)).status, 200);
assert.equal((await send('/api/me', undefined,techCookie)).status, 401);
console.log('Painel HTTP local: login, convite por administrador, ativação única, sessão e saída validados.');
const { acceptDeviceEnrollment, enrollmentProofMessage } = await import('./device-enrollment.mjs');
const tokenBytes = randomBytes(32);
const enrollmentToken = tokenBytes.toString('base64url');
const tokenHash = new Uint8Array(await crypto.subtle.digest('SHA-256', tokenBytes));
const destination = await crypto.subtle.generateKey('Ed25519', true, ['sign','verify']);
const outsider = await crypto.subtle.generateKey('Ed25519', true, ['sign','verify']);
const destinationKey = new Uint8Array(await crypto.subtle.exportKey('raw', destination.publicKey));
sql.prepare('INSERT INTO enrollment_challenges (challenge_hash,device_id,device_public_key,account_subject,expires_at) VALUES (?,?,?,?,?)')
  .run(tokenHash, 'pc-teste', destinationKey, 'admin', now + 60);
const localClickMessage = enrollmentProofMessage({token:enrollmentToken,device:'pc-teste',account:'admin',expires:now+60});
const signClick = async key => Buffer.from(await crypto.subtle.sign('Ed25519', key, localClickMessage)).toString('base64url');
assert.equal(await acceptDeviceEnrollment(db, {token:enrollmentToken,signature:await signClick(outsider.privateKey)}, now+2),false);
assert.equal(sql.prepare('SELECT count(*) AS total FROM support_grants').get().total,0);
assert.equal(await acceptDeviceEnrollment(db, {token:enrollmentToken,signature:await signClick(destination.privateKey)}, now+60),false);
assert.equal(await acceptDeviceEnrollment(db, {token:enrollmentToken,signature:await signClick(destination.privateKey)}, now+2),true);
assert.equal(await acceptDeviceEnrollment(db, {token:enrollmentToken,signature:await signClick(destination.privateKey)}, now+3),false);
assert.equal(sql.prepare('SELECT device_id FROM support_grants WHERE account_subject=?').get('admin').device_id,'pc-teste');
console.log('Aceite no serviço: assinatura do PC exigida; aceite expirado, repetido ou de outro PC rejeitado.');
const { verifySessionTicket } = await import('./session-ticket.mjs');
const serverSigning = await crypto.subtle.generateKey('Ed25519', false, ['sign','verify']);
const signedPanel = createPanel(db, { ...settings, origin, ticketSigningKey: serverSigning.privateKey });
const controller = await crypto.subtle.generateKey('Ed25519', true, ['sign','verify']);
const sessionChallenge = randomBytes(32).toString('base64url');
const loginBinding = {
  device: 'pc-teste',
  challenge: sessionChallenge,
  controllerKey: Buffer.from(await crypto.subtle.exportKey('raw', controller.publicKey)).toString('base64url'),
};
const connection = (cookie, data = loginBinding) => signedPanel(new Request(origin + '/api/connections', {
  method: 'POST',
  headers: { Origin: origin, 'Content-Type': 'application/json', ...(cookie ? { Cookie: cookie } : {}) },
  body: JSON.stringify(data),
}), '192.0.2.3', now + 3);

assert.equal((await connection()).status, 401);
assert.equal((await connection(adminCookie, { ...loginBinding, device: 'pc-externo' })).status, 403);
const granted = await connection(adminCookie);
assert.equal(granted.status, 201);
const { ticket: authorizedTicket } = await granted.json();
const controllerSignature = Buffer.from(await crypto.subtle.sign('Ed25519', controller.privateKey, new TextEncoder().encode(authorizedTicket))).toString('base64url');
const once = new Set([sessionChallenge]);
assert.deepEqual(await verifySessionTicket(serverSigning.publicKey, authorizedTicket, controllerSignature, loginBinding, now + 4, c => once.delete(c)), { account: 'admin' });
assert.equal(await verifySessionTicket(serverSigning.publicKey, authorizedTicket, controllerSignature, loginBinding, now + 5, c => once.delete(c)), null);
sql.prepare('UPDATE support_grants SET revoked_at = ? WHERE device_id = ?').run(now+5,'pc-teste');
assert.equal((await connection(adminCookie)).status,403);
console.log('Painel emite autorização só após vínculo válido; dispositivo externo, revogação e reutilização bloqueados.');
const remoteRequest = (path, data, cookie) => signedPanel(new Request(origin + path, {
  method: 'POST',
  headers: { Origin: origin, 'Content-Type': 'application/json', ...(cookie ? { Cookie: cookie } : {}) },
  body: JSON.stringify(data),
}), '192.0.2.4', now + 10);
const newDestination = await crypto.subtle.generateKey('Ed25519', true, ['sign','verify']);
const publicKey = Buffer.from(await crypto.subtle.exportKey('raw',newDestination.publicKey)).toString('base64url');
const setup = { device: 'pc-aceite-api', devicePublicKey: publicKey };
assert.equal((await remoteRequest('/api/device-enrollment', setup)).status,401);
const started = await remoteRequest('/api/device-enrollment', setup,adminCookie);
assert.equal(started.status,201);
const registration = await started.json();
assert.equal((await remoteRequest('/api/device-enrollment/info', {token: 'x'})).status,403);
const info = await remoteRequest('/api/device-enrollment/info', {token: registration.token});
assert.equal(info.status,200);
assert.deepEqual(await info.json(), {
  device: setup.device, devicePublicKey: publicKey, account: 'admin', expires: registration.expires,
});

assert.equal(sql.prepare('SELECT count(*) n FROM support_devices WHERE device_id=?').get(setup.device).n,0);
const message = enrollmentProofMessage(registration);
const demoApproval = async pair => ({
  token: registration.token,
  signature: Buffer.from(await crypto.subtle.sign('Ed25519',pair.privateKey,message)).toString('base64url'),
});
assert.equal((await remoteRequest('/api/device-enrollment/approve', await demoApproval(outsider))).status,403);
assert.equal((await remoteRequest('/api/device-enrollment/approve', await demoApproval(newDestination))).status,201);
assert.equal((await remoteRequest('/api/device-enrollment/approve', await demoApproval(newDestination))).status,403);
assert.equal(sql.prepare('SELECT device_id FROM support_grants WHERE device_id=? AND account_subject=?').get(setup.device,'admin').device_id, setup.device);
const wrongKey = Buffer.from(await crypto.subtle.exportKey('raw',outsider.publicKey)).toString('base64url');
assert.equal((await remoteRequest('/api/device-enrollment',{...setup,devicePublicKey:wrongKey},adminCookie)).status,403);
console.log('Rotas de cadastro testadas: sem conta, assinatura de terceiro, repetição e troca de chave bloqueados.');
const replacement = 'Aa !?ç#';
const newLogin = await send('/api/login', {cpf, password: secret});
assert.equal(newLogin.status,200);
const toChange = newLogin.headers.get('set-cookie').split(';')[0];
assert.equal((await send('/api/password',{current:'wrong',password:replacement},toChange)).status,403);
assert.equal((await send('/api/password',{current:secret,password:replacement},toChange)).status,200);
assert.equal((await send('/api/me',undefined,toChange)).status,401);
assert.equal((await send('/api/login',{cpf,password:secret})).status,401);
assert.equal((await send('/api/login',{cpf,password:replacement})).status,200);
console.log('Troca de senha testada: caracteres especiais e senha curta aceitos, sessão anterior revogada.');
