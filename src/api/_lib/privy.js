import crypto from 'node:crypto';
import { encodeBase58, isValidWalletAddress } from './validation.js';

const PRIVY_API_BASE = 'https://api.privy.io/v1';

// CashAddr base32 alphabet & polymod generator
const CASHADDR_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';

/**
 * Normalize multi-line PEM stored in single-line env vars (handles \n escapes,
 * optional wallet-auth: prefix, or bare PKCS#8 Base64 body without PEM headers).
 */
export function normalizePemEnv(raw) {
  let s = String(raw || '')
    .trim()
    .replace(/^["']|["']$/g, '')
    .replace(/\\n/g, '\n')
    .replace(/\r\n/g, '\n')
    .trim();
  if (!s) return '';
  if (s.startsWith('wallet-auth:')) {
    s = s.slice('wallet-auth:'.length).trim();
  }
  if (!s.includes('-----BEGIN') && /^[A-Za-z0-9+/=\s]+$/.test(s) && s.length >= 60) {
    const cleanB64 = s.replace(/\s+/g, '');
    const wrapped = (cleanB64.match(/.{1,64}/g) || [cleanB64]).join('\n');
    return `-----BEGIN PRIVATE KEY-----\n${wrapped}\n-----END PRIVATE KEY-----\n`;
  }
  return s;
}

export function isPrivyConfigured() {
  return Boolean(String(process.env.PRIVY_APP_ID || '').trim() && String(process.env.PRIVY_APP_SECRET || '').trim());
}

export function getPrivyPublicConfig() {
  const appId = String(process.env.PRIVY_APP_ID || '').trim();
  const hasSecret = Boolean(String(process.env.PRIVY_APP_SECRET || '').trim());
  const coSignerPem = normalizePemEnv(process.env.PRIVY_POLICY_COSIGNER_PRIVATE_KEY);
  return {
    configured: Boolean(appId && hasSecret),
    appId,
    hasCoSignerKey: Boolean(coSignerPem),
  };
}

/**
 * Deterministic RFC 8785 (JCS) JSON Canonicalization for Privy P-256 request signing
 * and canonical transaction payload hashing.
 */
export function canonicalizeJsonRfc8785(value) {
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean') return value ? 'true' : 'false';
  if (t === 'number') {
    if (!Number.isFinite(value)) return 'null';
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (t === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) {
    const items = value.map((item) => (item === undefined ? 'null' : canonicalizeJsonRfc8785(item)));
    return `[${items.join(',')}]`;
  }
  if (t === 'object') {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort();
    const parts = keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJsonRfc8785(value[k])}`);
    return `{${parts.join(',')}}`;
  }
  return 'null';
}

/**
 * Extract SPKI DER Base64 public key from an ECDSA P-256 private key PEM
 * (used when registering Paykub's Policy Co-Signer inside Privy Key Quorums).
 */
export function getCoSignerPublicKeyBase64(privateKeyPem) {
  const pem = normalizePemEnv(privateKeyPem);
  if (!pem) return '';
  const privKey = crypto.createPrivateKey(pem);
  const pubKey = crypto.createPublicKey(privKey);
  return pubKey.export({ type: 'spki', format: 'der' }).toString('base64');
}

/**
 * Sign a Privy REST API request payload per Privy Authorization Signature v1 spec
 * (ECDSA P-256 over RFC 8785 canonical JSON).
 */
export function signPrivyAuthorizationRequest({
  method,
  url,
  body = {},
  headers = {},
  privateKeyPem = '',
}) {
  const pem = normalizePemEnv(privateKeyPem || process.env.PRIVY_POLICY_COSIGNER_PRIVATE_KEY);
  if (!pem) {
    throw new Error('Privy authorization signing key is not configured');
  }

  const privyHeaders = {};
  for (const [k, v] of Object.entries(headers || {})) {
    const lower = String(k).toLowerCase();
    if (lower.startsWith('privy-') && lower !== 'privy-authorization-signature' && v !== undefined && v !== null) {
      privyHeaders[lower] = String(v);
    }
  }

  const payload = {
    version: 1,
    method: String(method || 'POST').toUpperCase(),
    url: String(url || '').replace(/\/+$/, ''),
    body: body && typeof body === 'object' ? body : {},
    headers: privyHeaders,
  };

  const canonical = canonicalizeJsonRfc8785(payload);
  const signature = crypto.sign('sha256', Buffer.from(canonical, 'utf8'), pem);
  return signature.toString('base64');
}

function doubleSha256(buf) {
  return crypto
    .createHash('sha256')
    .update(crypto.createHash('sha256').update(buf).digest())
    .digest();
}

function p2pkhBase58Check(versionByte, hash160) {
  const payload = Buffer.concat([Buffer.from([versionByte]), hash160]);
  const checksum = doubleSha256(payload).subarray(0, 4);
  return encodeBase58(Buffer.concat([payload, checksum]));
}

function cashAddrPolymod(values) {
  const GENERATORS = [0x98f2bc8e61n, 0x79b76d99e2n, 0xf33e5fb3c4n, 0xae2eabe2a8n, 0x1e4f43e470n];
  let c = 1n;
  for (const d of values) {
    const c0 = c >> 35n;
    c = ((c & 0x07ffffffffn) << 5n) ^ BigInt(d);
    for (let i = 0; i < 5; i += 1) {
      if ((c0 >> BigInt(i)) & 1n) {
        c ^= GENERATORS[i];
      }
    }
  }
  return c ^ 1n;
}

function convertBits(data, fromBits, toBits, pad = true) {
  let acc = 0;
  let bits = 0;
  const ret = [];
  const maxv = (1 << toBits) - 1;
  for (const value of data) {
    acc = (acc << fromBits) | value;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      ret.push((acc >> bits) & maxv);
    }
  }
  if (pad && bits > 0) {
    ret.push((acc << (toBits - bits)) & maxv);
  }
  return ret;
}

function encodeCashAddrP2PKH(hash160) {
  const prefix = 'bitcoincash';
  const prefixData = [...prefix].map((ch) => ch.charCodeAt(0) & 0x1f).concat([0]);
  const versionByte = 0x00; // P2PKH (type=0, size=20 bytes)
  const payload5 = convertBits([versionByte, ...hash160], 8, 5, true);
  const checksumVal = cashAddrPolymod(prefixData.concat(payload5, [0, 0, 0, 0, 0, 0, 0, 0]));
  const checksum5 = [];
  for (let i = 7; i >= 0; i -= 1) {
    checksum5.push(Number((checksumVal >> BigInt(i * 5)) & 0x1fn));
  }
  const encoded = payload5
    .concat(checksum5)
    .map((v) => CASHADDR_CHARSET[v])
    .join('');
  return `${prefix}:${encoded}`;
}

/**
 * Compress a 33-byte (02/03) or 65-byte (04) secp256k1 public key hex string.
 */
export function compressSecp256k1Pubkey(pubKeyHex) {
  const clean = String(pubKeyHex || '').trim().replace(/^0x/i, '').toLowerCase();
  if (/^(02|03)[0-9a-f]{64}$/.test(clean)) {
    return Buffer.from(clean, 'hex');
  }
  if (/^04[0-9a-f]{128}$/.test(clean)) {
    const xHex = clean.slice(2, 66);
    const yLastByte = parseInt(clean.slice(128, 130), 16);
    const prefix = yLastByte % 2 === 0 ? '02' : '03';
    return Buffer.from(`${prefix}${xHex}`, 'hex');
  }
  throw new Error('Expected compressed (33-byte) or uncompressed (65-byte) secp256k1 public key');
}

/**
 * Deterministically derive Litecoin, Dogecoin, Bitcoin Cash (CashAddr), and Dash
 * mainnet addresses from a Privy Bitcoin secp256k1 compressed public key.
 * All 4 spend via raw_sign against that shared Bitcoin secp256k1 keypair inside TEE.
 */
export function deriveUtxoAddressesFromSecp256k1Pubkey(pubKeyHex) {
  const compressed = compressSecp256k1Pubkey(pubKeyHex);
  const sha = crypto.createHash('sha256').update(compressed).digest();
  const hash160 = crypto.createHash('ripemd160').update(sha).digest();

  const addresses = {
    litecoin: p2pkhBase58Check(0x30, hash160),
    dogecoin: p2pkhBase58Check(0x1e, hash160),
    bitcoincash: encodeCashAddrP2PKH(hash160),
    dash: p2pkhBase58Check(0x4c, hash160),
  };

  for (const [key, addr] of Object.entries(addresses)) {
    if (!isValidWalletAddress(key, addr)) {
      throw new Error(`Derived invalid ${key} address`);
    }
  }
  return addresses;
}

export const PRIVY_NATIVE_CHAIN_SPECS = [
  { walletKey: 'evm', chainType: 'ethereum', tier: 3 },
  { walletKey: 'solana', chainType: 'solana', tier: 3 },
  { walletKey: 'tron', chainType: 'tron', tier: 3 },
  { walletKey: 'sui', chainType: 'sui', tier: 2 },
  { walletKey: 'aptos', chainType: 'aptos', tier: 2 },
  { walletKey: 'stellar', chainType: 'stellar', tier: 2 },
  { walletKey: 'xrp', chainType: 'xrpl', tier: 2 },
  { walletKey: 'bitcoin', chainType: 'bitcoin-segwit', tier: 1 },
  { walletKey: 'ton', chainType: 'ton', tier: 1 },
];

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export async function privyRequest({
  method = 'GET',
  path,
  body = undefined,
  authorizationSignatures = [],
  idempotencyKey = '',
  maxRetries = 3,
}) {
  const appId = String(process.env.PRIVY_APP_ID || '').trim();
  const appSecret = String(process.env.PRIVY_APP_SECRET || '').trim();
  if (!appId || !appSecret) {
    throw new Error('Privy credentials (PRIVY_APP_ID / PRIVY_APP_SECRET) are not configured');
  }

  const cleanPath = String(path || '').startsWith('/') ? path : `/${path}`;
  const fullUrl = `${PRIVY_API_BASE}${cleanPath}`;
  const basicAuth = Buffer.from(`${appId}:${appSecret}`, 'utf8').toString('base64');

  const headers = {
    Authorization: `Basic ${basicAuth}`,
    'privy-app-id': appId,
    'Content-Type': 'application/json',
  };
  if (idempotencyKey) {
    headers['privy-idempotency-key'] = String(idempotencyKey);
  }
  const sigs = (authorizationSignatures || []).map((s) => String(s || '').trim()).filter(Boolean);
  if (sigs.length > 0) {
    headers['privy-authorization-signature'] = sigs.join(',');
  }

  for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 12_000);
    try {
      const resp = await fetch(fullUrl, {
        method: String(method || 'GET').toUpperCase(),
        headers,
        body: body !== undefined && method.toUpperCase() !== 'GET' ? JSON.stringify(body) : undefined,
        signal: controller.signal,
      });
      const text = await resp.text();
      let json = {};
      try {
        json = text ? JSON.parse(text) : {};
      } catch {
        json = { raw: text };
      }

      if ((resp.status === 429 || resp.status === 502 || resp.status === 503) && attempt < maxRetries) {
        const retryAfterSec = Number(resp.headers.get('retry-after') || 0);
        const backoffMs =
          Number.isFinite(retryAfterSec) && retryAfterSec > 0
            ? Math.min(5000, retryAfterSec * 1000)
            : 900 * (attempt + 1);
        await sleep(backoffMs);
        continue;
      }

      if (!resp.ok) {
        const msg = json?.error || json?.message || `Privy HTTP ${resp.status}`;
        const err = new Error(String(msg));
        err.status = resp.status;
        err.privyBody = json;
        throw err;
      }
      return json;
    } finally {
      clearTimeout(timer);
    }
  }
  throw new Error('Privy request exhausted retries');
}

async function ensurePrivyUserByEmail(email) {
  const cleanEmail = String(email || '').trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
    throw new Error('Verified account email is required to provision embedded wallets');
  }

  try {
    return await privyRequest({
      method: 'POST',
      path: '/users/email/address',
      body: { address: cleanEmail },
    });
  } catch (err) {
    if (err?.status !== 404 && !String(err?.message || '').toLowerCase().includes('not found')) {
      if (err?.status && err.status >= 500) throw err;
    }
  }

  return await privyRequest({
    method: 'POST',
    path: '/users',
    body: {
      linked_accounts: [
        {
          type: 'email',
          address: cleanEmail,
        },
      ],
    },
  });
}

function indexExistingPrivyWallets(privyUser, existingChainWallets = {}) {
  const byKey = { ...(existingChainWallets || {}) };
  const linked = Array.isArray(privyUser?.linked_accounts) ? privyUser.linked_accounts : [];
  for (const acc of linked) {
    if (acc?.type !== 'wallet' || !acc?.address) continue;
    const ct = String(acc.chain_type || '').toLowerCase();
    const spec = PRIVY_NATIVE_CHAIN_SPECS.find((s) => s.chainType === ct);
    if (!spec) continue;
    byKey[spec.walletKey] = {
      privy_wallet_id: acc.id || byKey[spec.walletKey]?.privy_wallet_id || '',
      chain_type: ct,
      address: acc.address,
      public_key: acc.public_key || byKey[spec.walletKey]?.public_key || '',
      derivation_source: 'privy_native',
      tier: spec.tier,
      created_at: byKey[spec.walletKey]?.created_at || new Date().toISOString(),
    };
  }
  return byKey;
}

const UTXO_DERIVED_KEYS = ['litecoin', 'dogecoin', 'bitcoincash', 'dash'];

/**
 * Resolve strictly the Privy native specs & derived UTXO keys needed for selectedKeys.
 * When user enables only EVM, only 1 EVM wallet is created (no unused chain spam).
 */
export function resolveRequiredPrivyChainSpecs(selectedKeys = null) {
  if (!Array.isArray(selectedKeys) || selectedKeys.length === 0) {
    return {
      nativeSpecs: [...PRIVY_NATIVE_CHAIN_SPECS],
      utxoKeys: [...UTXO_DERIVED_KEYS],
    };
  }
  const wanted = new Set(
    selectedKeys.map((k) => String(k || '').trim().toLowerCase()).filter(Boolean)
  );
  const utxoKeys = UTXO_DERIVED_KEYS.filter((u) => wanted.has(u));
  const needBitcoinRoot = wanted.has('bitcoin') || utxoKeys.length > 0;
  const nativeSpecs = PRIVY_NATIVE_CHAIN_SPECS.filter(
    (s) => wanted.has(s.walletKey) || (s.walletKey === 'bitcoin' && needBitcoinRoot)
  );
  return { nativeSpecs, utxoKeys };
}

/**
 * Provision non-custodial embedded wallets ONLY for the requested chain families
 * (or all 10 families when selectedKeys is omitted).
 * NEVER stores private keys — returns only public addresses, compressed pubkeys & wallet IDs.
 */
export async function provisionMerchantEmbeddedWallets({
  userId,
  email = '',
  existingPrivyUserId = '',
  existingKeyQuorumId = '',
  existingChainWallets = {},
  selectedKeys = null,
}) {
  if (!isPrivyConfigured()) {
    throw new Error('Privy App ID / Secret are not configured on the server');
  }
  if (!userId) {
    throw new Error('Authenticated Supabase userId is required');
  }

  const privyUser = existingPrivyUserId
    ? await privyRequest({ method: 'GET', path: `/users/${encodeURIComponent(existingPrivyUserId)}` }).catch(() =>
        ensurePrivyUserByEmail(email)
      )
    : await ensurePrivyUserByEmail(email);

  const privyUserId = String(privyUser?.id || existingPrivyUserId || '').trim();
  if (!privyUserId) {
    throw new Error('Unable to resolve Privy user ID');
  }

  let quorumId = String(existingKeyQuorumId || '').trim();
  const coSignerPem = normalizePemEnv(process.env.PRIVY_POLICY_COSIGNER_PRIVATE_KEY);
  let quorumMode = coSignerPem ? 'policy_cosigner_2of2' : 'privy_enclave_only';

  if (coSignerPem && !quorumId) {
    try {
      const pubKeyBase64 = getCoSignerPublicKeyBase64(coSignerPem);
      const quorum = await privyRequest({
        method: 'POST',
        path: '/key_quorums',
        body: {
          display_name: `Paykub 2-of-2 Quorum (${userId.slice(0, 8)})`,
          authorization_threshold: 2,
          user_ids: [privyUserId],
          public_keys: [pubKeyBase64],
        },
      });
      if (quorum?.id) {
        quorumId = String(quorum.id);
      }
    } catch {
      // Degrade gracefully to user-owned enclave wallets if org quorum quota restricts custom quorums
      quorumMode = 'privy_enclave_only';
    }
  }

  const chainWallets = indexExistingPrivyWallets(privyUser, existingChainWallets);
  const { nativeSpecs, utxoKeys } = resolveRequiredPrivyChainSpecs(selectedKeys);

  for (const spec of nativeSpecs) {
    const existing = chainWallets[spec.walletKey];
    if (existing?.privy_wallet_id && existing?.address) continue;

    await sleep(220);

    const createBody = quorumId
      ? { chain_type: spec.chainType, owner_id: quorumId }
      : { chain_type: spec.chainType, owner: { user_id: privyUserId } };

    let created;
    try {
      created = await privyRequest({
        method: 'POST',
        path: '/wallets',
        body: createBody,
      });
    } catch (err) {
      if (quorumId) {
        // Fallback to user-owned enclave wallet if org quorum owner_id isn't accepted for this chain_type
        created = await privyRequest({
          method: 'POST',
          path: '/wallets',
          body: { chain_type: spec.chainType, owner: { user_id: privyUserId } },
        });
      } else {
        throw err;
      }
    }

    chainWallets[spec.walletKey] = {
      privy_wallet_id: String(created?.id || ''),
      chain_type: spec.chainType,
      address: String(created?.address || ''),
      public_key: String(created?.public_key || ''),
      derivation_source: 'privy_native',
      tier: spec.tier,
      created_at: new Date().toISOString(),
    };
  }

  // Derive requested UTXO addresses (LTC / DOGE / BCH / DASH) from Bitcoin secp256k1 compressed pubkey
  const btcEntry = chainWallets.bitcoin;
  if (btcEntry?.public_key && utxoKeys.length > 0) {
    const utxoMap = deriveUtxoAddressesFromSecp256k1Pubkey(btcEntry.public_key);
    for (const key of utxoKeys) {
      const addr = utxoMap[key];
      if (!addr) continue;
      chainWallets[key] = {
        privy_wallet_id: btcEntry.privy_wallet_id,
        chain_type: 'bitcoin-segwit',
        address: addr,
        public_key: btcEntry.public_key,
        derivation_source: 'btc_secp256k1_shared',
        tier: 1,
        created_at: chainWallets[key]?.created_at || new Date().toISOString(),
      };
    }
  }

  const walletsPatch = {};
  for (const [key, meta] of Object.entries(chainWallets)) {
    if (meta?.address) {
      walletsPatch[key] = meta.address;
    }
  }

  return {
    privyUserId,
    privyKeyQuorumId: quorumId,
    quorumMode,
    chainWallets,
    walletsPatch,
  };
}

export function resolvePrivyCaip2(chain) {
  const family = String(chain?.family || '').trim().toLowerCase();
  if (family === 'evm') {
    const cid = Number(chain?.chain_id || 0);
    return cid > 0 ? `eip155:${cid}` : '';
  }
  if (family === 'solana') {
    return chain?.is_testnet
      ? 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1'
      : 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';
  }
  return '';
}

export function isGasSponsorshipSupported(chain) {
  const family = String(chain?.family || '').trim().toLowerCase();
  if (family === 'evm') {
    return Number(chain?.chain_id || 0) > 0;
  }
  return family === 'solana';
}

/**
 * Execute an RPC sign/send (with optional Phase 1.5 gas sponsorship) or Tier-1 raw_sign
 * call through Privy TEE Enclave.
 */
export async function signWalletTransactionViaPrivy({
  walletId,
  tier = 3,
  rpcMethod = '',
  caip2 = '',
  chainType = '',
  sponsor = false,
  params = {},
  rawHash = '',
  userAuthorizationSignature = '',
  idempotencyKey = '',
}) {
  if (!walletId) throw new Error('Missing Privy walletId');
  const isRawSign = Number(tier) === 1 || Boolean(rawHash);
  const path = isRawSign
    ? `/wallets/${encodeURIComponent(walletId)}/raw_sign`
    : `/wallets/${encodeURIComponent(walletId)}/rpc`;

  let body;
  if (isRawSign) {
    body = { params: { hash: String(rawHash) } };
  } else {
    body = { method: String(rpcMethod), params: params || {} };
    if (caip2) body.caip2 = String(caip2);
    if (chainType) body.chain_type = String(chainType);
    if (sponsor) body.sponsor = true;
  }

  const appId = String(process.env.PRIVY_APP_ID || '').trim();
  const fullUrl = `${PRIVY_API_BASE}${path}`;
  const sigs = [];

  const signHeaders = { 'privy-app-id': appId };
  if (idempotencyKey) {
    signHeaders['privy-idempotency-key'] = String(idempotencyKey);
  }

  const coSignerPem = normalizePemEnv(process.env.PRIVY_POLICY_COSIGNER_PRIVATE_KEY);
  if (coSignerPem) {
    sigs.push(
      signPrivyAuthorizationRequest({
        method: 'POST',
        url: fullUrl,
        body,
        headers: signHeaders,
        privateKeyPem: coSignerPem,
      })
    );
  }
  if (userAuthorizationSignature) {
    sigs.push(String(userAuthorizationSignature).trim());
  }

  return await privyRequest({
    method: 'POST',
    path,
    body,
    authorizationSignatures: sigs,
    idempotencyKey,
  });
}
