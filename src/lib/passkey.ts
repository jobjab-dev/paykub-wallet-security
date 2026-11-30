export function isPasskeySupported(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.PublicKeyCredential !== 'undefined' &&
    typeof navigator !== 'undefined' &&
    Boolean(navigator.credentials?.create) &&
    Boolean(navigator.credentials?.get)
  );
}

export function base64UrlToUint8Array(b64u: string): Uint8Array {
  const raw = String(b64u || '').replace(/-/g, '+').replace(/_/g, '/');
  const pad = raw.length % 4 === 0 ? '' : '='.repeat(4 - (raw.length % 4));
  const bin = atob(raw + pad);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

export function arrayBufferToBase64Url(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function arrayBufferToBase64(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

export interface PasskeyRegistrationPayload {
  credentialId: string;
  challenge: string;
  clientDataJSON: string;
  authenticatorData: string;
  publicKeySpki: string;
  algorithm: number;
  transports: string[];
}

export async function registerDevicePasskey(params: {
  challenge: string;
  rpId: string;
  userId: string;
  userEmail: string;
}): Promise<PasskeyRegistrationPayload> {
  if (!isPasskeySupported()) {
    throw new Error('This browser does not support WebAuthn Passkeys');
  }

  const userIdBytes = new TextEncoder().encode(params.userId.slice(0, 64));
  let credential: PublicKeyCredential | null = null;
  try {
    credential = (await navigator.credentials.create({
      publicKey: {
        challenge: base64UrlToUint8Array(params.challenge) as BufferSource,
        rp: {
          name: 'Paykub Merchant Security',
          id: params.rpId,
        },
        user: {
          id: userIdBytes as BufferSource,
          name: params.userEmail || 'merchant@paykub.org',
          displayName: params.userEmail || 'Paykub Merchant',
        },
        pubKeyCredParams: [
          { alg: -7, type: 'public-key' },   // ES256 (P-256)
          { alg: -257, type: 'public-key' }, // RS256 fallback
        ],
        authenticatorSelection: {
          residentKey: 'preferred',
          userVerification: 'preferred',
        },
        timeout: 60_000,
        attestation: 'none',
      },
    })) as PublicKeyCredential | null;
  } catch (err) {
    if (err instanceof DOMException && err.name === 'NotAllowedError') {
      throw new Error(
        `Passkey registration was cancelled or blocked for domain "${params.rpId}" (current host: ${window.location.hostname}).`
      );
    }
    throw err;
  }

  if (!credential) {
    throw new Error('Passkey creation was cancelled');
  }

  const response = credential.response as AuthenticatorAttestationResponse;
  const spkiBuf = response.getPublicKey?.();
  const authDataBuf = response.getAuthenticatorData?.();
  if (!spkiBuf || !authDataBuf) {
    throw new Error('Browser did not expose WebAuthn SPKI public key or authenticatorData');
  }

  return {
    credentialId: arrayBufferToBase64Url(credential.rawId),
    challenge: params.challenge,
    clientDataJSON: arrayBufferToBase64Url(response.clientDataJSON),
    authenticatorData: arrayBufferToBase64Url(authDataBuf),
    publicKeySpki: arrayBufferToBase64(spkiBuf),
    algorithm: response.getPublicKeyAlgorithm?.() ?? -7,
    transports: response.getTransports?.() || [],
  };
}

export interface PasskeyAssertionPayload {
  credentialId: string;
  challenge: string;
  clientDataJSON: string;
  authenticatorData: string;
  signature: string;
}

export async function signChallengeWithPasskey(params: {
  challenge: string;
  rpId: string;
  allowedCredentialIds?: string[];
}): Promise<PasskeyAssertionPayload> {
  if (!isPasskeySupported()) {
    throw new Error('This browser does not support WebAuthn Passkeys');
  }

  const allowCredentials: PublicKeyCredentialDescriptor[] = (params.allowedCredentialIds || [])
    .filter(Boolean)
    .map((id) => ({
      type: 'public-key',
      id: base64UrlToUint8Array(id) as BufferSource,
    }));

  let credential: PublicKeyCredential | null = null;
  try {
    credential = (await navigator.credentials.get({
      publicKey: {
        challenge: base64UrlToUint8Array(params.challenge) as BufferSource,
        rpId: params.rpId,
        allowCredentials: allowCredentials.length > 0 ? allowCredentials : undefined,
        userVerification: 'preferred',
        timeout: 60_000,
      },
    })) as PublicKeyCredential | null;
  } catch (err) {
    if (err instanceof DOMException && err.name === 'NotAllowedError') {
      throw new Error(
        `Passkey prompt was cancelled or timed out on "${params.rpId}".`
      );
    }
    throw err;
  }

  if (!credential) {
    throw new Error('Passkey verification was cancelled');
  }

  const response = credential.response as AuthenticatorAssertionResponse;
  return {
    credentialId: arrayBufferToBase64Url(credential.rawId),
    challenge: params.challenge,
    clientDataJSON: arrayBufferToBase64Url(response.clientDataJSON),
    authenticatorData: arrayBufferToBase64Url(response.authenticatorData),
    signature: arrayBufferToBase64Url(response.signature),
  };
}
