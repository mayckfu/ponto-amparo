import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { cpfLookup, createPasswordVerifier, newOpaqueToken, normalizeCpf, opaqueTokenDigest, verifyPassword } from './credentials.mjs';

const key = randomBytes(32);
assert.equal(normalizeCpf('529.982.247-25'), '52998224725');
assert.equal(normalizeCpf('529.982.247-24'), null);
assert.equal(normalizeCpf('111.111.111-11'), null);
assert.deepEqual(cpfLookup(key, '529.982.247-25'), cpfLookup(key, '52998224725'));
assert.notDeepEqual(cpfLookup(key, '52998224725'), cpfLookup(randomBytes(32), '52998224725'));

const password = 'senha-de-teste-nao-publicar';
const verifier = await createPasswordVerifier(key, password);
assert.notEqual(verifier, await createPasswordVerifier(key, password));
assert.equal(await verifyPassword(key, password, verifier), true);
assert.equal(await verifyPassword(key, 'senha-de-teste-incorreta', verifier), false);
assert.equal(await verifyPassword(randomBytes(32), password, verifier), false);
assert.equal(await verifyPassword(key, password, 'malformed'), false);

const invite = newOpaqueToken(key, 'invite');
assert.deepEqual(opaqueTokenDigest(key, 'invite', invite.token), invite.digest);
assert.notDeepEqual(opaqueTokenDigest(key, 'session', invite.token), invite.digest);
assert.equal(opaqueTokenDigest(key, 'invite', invite.token + 'x'), null);
console.log('Credenciais verificadas com CPF de teste, senha incorreta e tokens de finalidades distintas.');
