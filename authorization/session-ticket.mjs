const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
const ttlSeconds = 60;
const purpose = 'sms-lagarto:remote-session:v1';

function encode(value) {
  return btoa(String.fromCharCode(...value)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

function decode(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) throw new Error('Invalid encoding');
  const bytes = Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/')), char => char.charCodeAt(0));
  if (encode(bytes) !== value) throw new Error('Non-canonical encoding');
  return bytes;
}

function validBinding({ account, device, challenge, controllerKey }) {
  return typeof account === 'string' && account.length > 0 && account.length <= 128 &&
    typeof device === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(device) &&
    decode(challenge).length === 32 && decode(controllerKey).length === 32;
}

export async function issueSessionTicket(privateKey, binding, now) {
  if (!Number.isSafeInteger(now) || now < 0 || !validBinding(binding)) throw new Error('Invalid binding');
  const { account, device, challenge, controllerKey } = binding;
  const data = encoder.encode(JSON.stringify({
    purpose, account, device, challenge, controllerKey, issuedAt: now, expires: now + ttlSeconds,
  }));
  const signature = await crypto.subtle.sign('Ed25519', privateKey, data);
  return encode(data) + '.' + encode(new Uint8Array(signature));
}

export async function verifySessionTicket(serverKey, ticket, controllerProof, expected, now, consumeChallenge) {
  try {
    if (!Number.isSafeInteger(now) || now < 0 || typeof ticket !== 'string' || ticket.length > 2048) return null;
    const segments = ticket.split('.');
    if (segments.length !== 2) return null;
    const data = decode(segments[0]);
    const signature = decode(segments[1]);
    if (!await crypto.subtle.verify('Ed25519', serverKey, signature, data)) return null;
    const payload = JSON.parse(decoder.decode(data));
    if (payload.purpose !== purpose || !validBinding(payload) ||
        payload.device !== expected.device || payload.challenge !== expected.challenge ||
        !Number.isSafeInteger(payload.issuedAt) || payload.issuedAt > now ||
        payload.expires !== payload.issuedAt + ttlSeconds || payload.expires <= now) return null;
    const controller = await crypto.subtle.importKey('raw', decode(payload.controllerKey), 'Ed25519', false, ['verify']);
    const proofBytes = decode(controllerProof);
    if (!await crypto.subtle.verify('Ed25519', controller, proofBytes, encoder.encode(ticket))) return null;
    if (!await consumeChallenge(payload.challenge)) return null;
    return { account: payload.account };
  } catch {
    return null;
  }
}
