import crypto from 'node:crypto';
import { safeTimingEqual } from './auth.js';
import { getAppOrigin } from './http.js';

export function base64UrlToBuffer(b64u) {
  const raw = String(b64u || '').trim().replace(/-/g, '+').replace(/_/g, '/');
  const pad = raw.length % 4 === 0 ? '' : '='.repeat(4 - (raw.length % 4));
  return Buffer.from(raw + pad, 'base64');
}

export function bufferToBase64Url(buf) {
  return Buffer.from(buf)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

export function generateWebAuthnChallenge() {
  return bufferToBase64Url(crypto.randomBytes(32));
}

export function resolveWebAuthnRpIdAndOrigin(req) {
  const originHeader = String(req?.headers?.origin || '').trim();
  const refererHeader = String(req?.headers?.referer || '').trim();
  const rawHost = String(req?.headers?.host || '').split(',')[0].trim();
  const appOrigin = getAppOrigin(req);
  let targetOrigin = appOrigin;

  if (originHeader && isAllowedWebAuthnOrigin(originHeader, appOrigin)) {
    targetOrigin = originHeader;
  } else if (refererHeader) {
    try {
      const refOrigin = new URL(refererHeader).origin;
      if (isAllowedWebAuthnOrigin(refOrigin, appOrigin)) {
        targetOrigin = refOrigin;
      }
    } catch {
      // ignore malformed referer
    }
  } else if (/^(localhost|127\.0\.0\.1)(:\d+)?$/i.test(rawHost)) {
    targetOrigin = `http://${rawHost}`;
  }

  const parsed = new URL(targetOrigin);
  return {
    rpId: parsed.hostname,
    origin: `${parsed.protocol}//${parsed.host}`,
  };
}

export function isAllowedWebAuthnOrigin(origin, expectedOrigin = 'https://paykub.org') {
  try {
    const clean = String(origin || '').trim();
    const parsed = new URL(clean);
    const normalized = `${parsed.protocol}//${parsed.host}`;
    const expected = new URL(expectedOrigin);
    const normalizedExpected = `${expected.protocol}//${expected.host}`;

    if (normalized === normalizedExpected) return true;
    if (parsed.protocol === 'https:' && (parsed.hostname === 'paykub.org' || parsed.hostname === 'www.paykub.org')) {
      return true;
    }
    if (
      parsed.protocol === 'http:' &&
      (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1')
    ) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

function parseClientDataJson(clientDataB64u) {
  const buf = base64UrlToBuffer(clientDataB64u);
  const parsed = JSON.parse(buf.toString('utf8'));
  return { buf, parsed };
}

function verifyAuthDataBase({ authenticatorData, expectedRpId }) {
  const authDataBuf = base64UrlToBuffer(authenticatorData);
  if (authDataBuf.length < 37) {
    throw new Error('Malformed authenticatorData (< 37 bytes)');
  }
  const rpIdHash = authDataBuf.subarray(0, 32);
  const expectedRpIdHash = crypto.createHash('sha256').update(String(expectedRpId || 'paykub.org'), 'utf8').digest();
  if (!crypto.timingSafeEqual(rpIdHash, expectedRpIdHash)) {
    throw new Error('WebAuthn rpIdHash mismatch');
  }
  const flags = authDataBuf[32];
  const userPresent = (flags & 0x01) !== 0;
  if (!userPresent) {
    throw new Error('WebAuthn User Present (UP) flag missing');
  }
  const signCount = authDataBuf.readUInt32BE(33);
  return { authDataBuf, flags, signCount };
}

function parseSpkiPublicKey(publicKeySpki) {
  const raw = String(publicKeySpki || '').trim();
  if (!raw) throw new Error('Missing SPKI public key');
  if (raw.includes('BEGIN PUBLIC KEY')) {
    return crypto.createPublicKey(raw);
  }
  return crypto.createPublicKey({
    key: Buffer.from(raw, 'base64'),
    format: 'der',
    type: 'spki',
  });
}

/**
 * Verify a browser navigator.credentials.create() passkey registration payload.
 */
export function verifyWebAuthnRegistration({
  clientDataJSON,
  authenticatorData,
  publicKeySpki,
  algorithm = -7,
  expectedChallenge,
  expectedOrigin,
  expectedRpId,
}) {
  const { parsed } = parseClientDataJson(clientDataJSON);
  if (parsed?.type !== 'webauthn.create') {
    throw new Error('Invalid WebAuthn ceremony type (expected webauthn.create)');
  }
  if (!safeTimingEqual(parsed?.challenge, expectedChallenge)) {
    throw new Error('WebAuthn registration challenge mismatch');
  }
  if (!isAllowedWebAuthnOrigin(parsed?.origin, expectedOrigin)) {
    throw new Error('WebAuthn registration origin rejected');
  }
  const { signCount } = verifyAuthDataBase({ authenticatorData, expectedRpId });
  const pubKey = parseSpkiPublicKey(publicKeySpki);
  const spkiBase64 = pubKey.export({ type: 'spki', format: 'der' }).toString('base64');

  const algNum = Number(algorithm);
  if (algNum !== -7 && algNum !== -257) {
    throw new Error('Unsupported WebAuthn public key algorithm (require ES256 or RS256)');
  }

  return {
    verified: true,
    signCount,
    publicKeySpki: spkiBase64,
    algorithm: algNum,
  };
}

/**
 * Verify a browser navigator.credentials.get() passkey assertion signature and monotonic signCount.
 */
export function verifyWebAuthnAssertion({
  clientDataJSON,
  authenticatorData,
  signature,
  publicKeySpki,
  previousSignCount = 0,
  expectedChallenge,
  expectedOrigin,
  expectedRpId,
}) {
  const { buf: clientDataBuf, parsed } = parseClientDataJson(clientDataJSON);
  if (parsed?.type !== 'webauthn.get') {
    throw new Error('Invalid WebAuthn ceremony type (expected webauthn.get)');
  }
  if (!safeTimingEqual(parsed?.challenge, expectedChallenge)) {
    throw new Error('WebAuthn assertion challenge mismatch');
  }
  if (!isAllowedWebAuthnOrigin(parsed?.origin, expectedOrigin)) {
    throw new Error('WebAuthn assertion origin rejected');
  }

  const { authDataBuf, signCount } = verifyAuthDataBase({ authenticatorData, expectedRpId });
  const prev = Number(previousSignCount || 0);
  if ((prev > 0 || signCount > 0) && signCount <= prev) {
    throw new Error('WebAuthn signCount rollback detected (possible cloned authenticator)');
  }

  const clientDataHash = crypto.createHash('sha256').update(clientDataBuf).digest();
  const signedData = Buffer.concat([authDataBuf, clientDataHash]);
  const sigBuf = base64UrlToBuffer(signature);
  const pubKey = parseSpkiPublicKey(publicKeySpki);

  const ok = crypto.verify('sha256', signedData, pubKey, sigBuf);
  if (!ok) {
    throw new Error('WebAuthn signature verification failed');
  }

  return {
    verified: true,
    newSignCount: signCount,
  };
}
