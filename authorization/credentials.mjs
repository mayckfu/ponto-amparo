import { createHmac, randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

const derive = promisify(scrypt);
const parameters = { N: 32768, r: 8, p: 3, maxmem: 64 * 1024 * 1024 };

export function normalizeCpf(input) {
  if (typeof input !== 'string') return null;
  const text = input.trim();
  if (!/^(?:\d{11}|\d{3}\.\d{3}\.\d{3}-\d{2})$/.test(text)) return null;
  const digits = text.replace(/[.-]/g, '');
  if (/^(\d)\1+$/.test(digits)) return null;
  for (const length of [9, 10]) {
    const sum = [...digits.slice(0, length)].reduce((result, digit, index) =>
      result + Number(digit) * (length + 1 - index), 0);
    if (Number(digits[length]) !== (sum * 10) % 11 % 10) return null;
  }
  return digits;
}

function mac(secret, context, value) {
  if (!(secret instanceof Uint8Array) || secret.byteLength < 32) throw new Error('Secret unavailable');
  return createHmac('sha256', secret).update(context).update('\0').update(value).digest();
}

export function cpfLookup(secret, cpf) {
  const normalized = normalizeCpf(cpf);
  return normalized ? mac(secret, 'sms-lagarto:cpf:v1', normalized) : null;
}

function isPasswordInput(password) {
  return typeof password === 'string' && password.length > 0 &&
    Buffer.byteLength(password, 'utf8') <= 256;
}

async function derivePassword(secret, password, salt) {
  return derive(mac(secret, 'sms-lagarto:password:v1', password), salt, 32, parameters);
}

export async function createPasswordVerifier(secret, password) {
  if (!isPasswordInput(password)) throw new Error('Password must be nonempty and within the supported size');
  const salt = randomBytes(16);
  const hash = await derivePassword(secret, password, salt);
  return ['scrypt-v1', salt.toString('base64url'), hash.toString('base64url')].join('$');
}

export async function verifyPassword(secret, password, verifier) {
  if (!isPasswordInput(password) || typeof verifier !== 'string' ||
      !/^scrypt-v1\$[A-Za-z0-9_-]{22}\$[A-Za-z0-9_-]{43}$/.test(verifier)) return false;
  const [, encodedSalt, encodedHash] = verifier.split('$');
  const salt = Buffer.from(encodedSalt, 'base64url');
  const expected = Buffer.from(encodedHash, 'base64url');
  const calculated = await derivePassword(secret, password, salt);
  return timingSafeEqual(expected, calculated);
}

export function newOpaqueToken(secret, purpose) {
  const token = randomBytes(32).toString('base64url');
  return { token, digest: opaqueTokenDigest(secret, purpose, token) };
}

export function opaqueTokenDigest(secret, purpose, token) {
  if (!['invite', 'session'].includes(purpose)) throw new Error('Invalid token purpose');
  if (typeof token !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(token) ||
      Buffer.from(token, 'base64url').toString('base64url') !== token) return null;
  return mac(secret, 'sms-lagarto:' + purpose + ':v1', token);
}
