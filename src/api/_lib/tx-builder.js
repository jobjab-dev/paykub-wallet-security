import crypto from 'node:crypto';
import { buildEvmRpcUrls } from './adapters/evm.js';
import { buildSolanaRpcUrls } from './adapters/solana.js';
import { fetchJsonTimeout, jsonRpc } from './http.js';
import { getTokenUsdPrice } from './pricing.js';
import { isGasSponsorshipSupported } from './privy.js';
import { atomicToDecimalString, decodeBase58, decodeBase58Check, tronBase58ToHex } from './validation.js';
import { estimateNativeGasRequirement } from './wallet-policy.js';

const SYSTEM_PROGRAM_ID = Buffer.alloc(32, 0);
const SPL_TOKEN_PROGRAM_ID = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
const SPL_TOKEN_2022_PROGRAM_ID = 'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb';

function encodeCompactU16(num) {
  let val = Number(num);
  const bytes = [];
  while (true) {
    let elem = val & 0x7f;
    val >>= 7;
    if (val === 0) {
      bytes.push(elem);
      break;
    }
    bytes.push(elem | 0x80);
  }
  return Buffer.from(bytes);
}

function decodeSolanaPubkey32(b58, label) {
  const buf = decodeBase58(b58);
  if (!buf || buf.length !== 32) {
    throw new Error(`Invalid Solana 32-byte public key (${label})`);
  }
  return buf;
}

function u64LeBuffer(atomic) {
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64LE(BigInt(String(atomic)), 0);
  return buf;
}

/**
 * Pure-Node Solana Legacy Native SOL Transfer Transaction Builder (Base64 wire format).
 */
export function buildSolanaNativeTransferTx({ fromAddress, toAddress, lamports, recentBlockhash }) {
  const fromBuf = decodeSolanaPubkey32(fromAddress, 'fromAddress');
  const toBuf = decodeSolanaPubkey32(toAddress, 'toAddress');
  const blockhashBuf = decodeSolanaPubkey32(recentBlockhash, 'recentBlockhash');
  const amount = BigInt(String(lamports || '0'));
  if (amount <= 0n) throw new Error('SOL transfer amount must be positive');

  const sameDest = fromAddress === toAddress;
  const accountKeys = sameDest ? [fromBuf, SYSTEM_PROGRAM_ID] : [fromBuf, toBuf, SYSTEM_PROGRAM_ID];
  const toIndex = sameDest ? 0 : 1;
  const programIndex = accountKeys.length - 1;

  // SystemProgram Transfer instruction: u32 LE index = 2, u64 LE lamports
  const data = Buffer.alloc(12);
  data.writeUInt32LE(2, 0);
  data.writeBigUInt64LE(amount, 4);

  const header = Buffer.from([1, 0, 1]); // 1 signer writable, 0 readonly signed, 1 readonly unsigned (SystemProgram)
  const msg = Buffer.concat([
    header,
    encodeCompactU16(accountKeys.length),
    ...accountKeys,
    blockhashBuf,
    encodeCompactU16(1), // 1 instruction
    Buffer.from([programIndex]),
    encodeCompactU16(2),
    Buffer.from([0, toIndex]),
    encodeCompactU16(data.length),
    data,
  ]);

  const tx = Buffer.concat([encodeCompactU16(1), Buffer.alloc(64, 0), msg]);
  return tx.toString('base64');
}

/**
 * Pure-Node Solana SPL / Token-2022 TransferChecked Legacy Transaction Builder.
 * Account layout places fee-payer/owner [fromAddress] first (writable signer),
 * writable ATAs [sourceAta, destAta] next, then readonly [mintAddress, tokenProgramId].
 */
export function buildSolanaSplTransferCheckedTx({
  fromAddress,
  sourceAta,
  mintAddress,
  destAta,
  amountAtomic,
  decimals,
  tokenProgramId = SPL_TOKEN_PROGRAM_ID,
  recentBlockhash,
}) {
  const fromBuf = decodeSolanaPubkey32(fromAddress, 'fromAddress');
  const srcBuf = decodeSolanaPubkey32(sourceAta, 'sourceAta');
  const dstBuf = decodeSolanaPubkey32(destAta, 'destAta');
  const mintBuf = decodeSolanaPubkey32(mintAddress, 'mintAddress');
  const progBuf = decodeSolanaPubkey32(tokenProgramId, 'tokenProgramId');
  const blockhashBuf = decodeSolanaPubkey32(recentBlockhash, 'recentBlockhash');

  const amount = BigInt(String(amountAtomic || '0'));
  if (amount <= 0n) throw new Error('SPL transfer amount must be positive');

  const sameAta = sourceAta === destAta;
  const accountKeys = sameAta
    ? [fromBuf, srcBuf, mintBuf, progBuf]
    : [fromBuf, srcBuf, dstBuf, mintBuf, progBuf];

  const srcIdx = 1;
  const dstIdx = sameAta ? 1 : 2;
  const mintIdx = sameAta ? 2 : 3;
  const progIdx = sameAta ? 3 : 4;

  // SPL Token TransferChecked instruction = 12, u64 amount LE, u8 decimals
  const data = Buffer.concat([Buffer.from([12]), u64LeBuffer(amount), Buffer.from([Number(decimals) & 0xff])]);

  // header: 1 writable signer (fromAddress), 0 readonly signers, 2 readonly unsigned (mint, tokenProgram)
  const header = Buffer.from([1, 0, 2]);
  const msg = Buffer.concat([
    header,
    encodeCompactU16(accountKeys.length),
    ...accountKeys,
    blockhashBuf,
    encodeCompactU16(1),
    Buffer.from([progIdx]),
    encodeCompactU16(4),
    Buffer.from([srcIdx, mintIdx, dstIdx, 0]), // source, mint, dest, owner(fromAddress)
    encodeCompactU16(data.length),
    data,
  ]);

  const tx = Buffer.concat([encodeCompactU16(1), Buffer.alloc(64, 0), msg]);
  return tx.toString('base64');
}

/**
 * Build deterministic EVM transaction request (native ETH/coin or ERC-20 transfer).
 */
export function buildEvmWithdrawalTransaction({ token, recipientAddress, amountAtomic }) {
  const atomic = BigInt(String(amountAtomic || '0'));
  if (atomic <= 0n) throw new Error('EVM transfer amount must be positive');
  const cleanRecipient = String(recipientAddress || '').trim();
  const isNative = token?.is_native || String(token?.contract_address || '').toLowerCase() === 'native';

  if (isNative) {
    return {
      to: cleanRecipient,
      value: `0x${atomic.toString(16)}`,
      data: '0x',
    };
  }

  const addrNoPrefix = cleanRecipient.toLowerCase().replace(/^0x/, '');
  if (!/^[0-9a-f]{40}$/.test(addrNoPrefix)) {
    throw new Error('Invalid EVM ERC-20 recipient address');
  }
  const calldata = `0xa9059cbb${addrNoPrefix.padStart(64, '0')}${atomic.toString(16).padStart(64, '0')}`;
  return {
    to: String(token.contract_address).trim(),
    value: '0x0',
    data: calldata,
  };
}

async function solanaRpcFallback(chain, method, params) {
  const urls = buildSolanaRpcUrls(chain);
  let lastErr = null;
  for (const url of urls) {
    try {
      return await jsonRpc(url, method, params, {}, 6500);
    } catch (e) {
      lastErr = e;
    }
  }
  throw lastErr || new Error('No Solana RPC available');
}

async function findSolanaTokenAccountForMint(chain, ownerAddress, mintAddress) {
  for (const programId of [SPL_TOKEN_PROGRAM_ID, SPL_TOKEN_2022_PROGRAM_ID]) {
    try {
      const res = await solanaRpcFallback(chain, 'getTokenAccountsByOwner', [
        ownerAddress,
        { mint: mintAddress },
        { encoding: 'jsonParsed' },
      ]);
      const accounts = Array.isArray(res?.value) ? res.value : [];
      if (accounts.length > 0) {
        const first = accounts[0];
        const parsedProg = first?.account?.owner || programId;
        return { pubkey: first.pubkey, programId: parsedProg };
      }
    } catch {
      // try next check
    }
  }
  return null;
}

/**
 * Fetch latest blockhash + ATAs and construct serialized Base64 Solana transaction.
 */
export async function buildSolanaWithdrawalTransaction({
  chain,
  token,
  senderAddress,
  recipientAddress,
  amountAtomic,
}) {
  const bhRes = await solanaRpcFallback(chain, 'getLatestBlockhash', [{ commitment: 'finalized' }]);
  const recentBlockhash = String(bhRes?.value?.blockhash || '').trim();
  if (!recentBlockhash) {
    throw new Error('Failed to fetch Solana recentBlockhash');
  }

  const isNative = token?.is_native || String(token?.contract_address || '').toLowerCase() === 'native';
  if (isNative) {
    const transactionBase64 = buildSolanaNativeTransferTx({
      fromAddress: senderAddress,
      toAddress: recipientAddress,
      lamports: amountAtomic,
      recentBlockhash,
    });
    return { transactionBase64, blockhash: recentBlockhash, tokenProgramId: 'system' };
  }

  const mint = String(token?.contract_address || '').trim();
  const [srcInfo, dstInfo] = await Promise.all([
    findSolanaTokenAccountForMint(chain, senderAddress, mint),
    findSolanaTokenAccountForMint(chain, recipientAddress, mint),
  ]);

  if (!srcInfo?.pubkey) {
    throw new Error(`No ${token.symbol} token account found in sender Solana wallet`);
  }
  if (!dstInfo?.pubkey) {
    throw new Error(
      `Recipient wallet does not have an initialized ${token.symbol} token account (ATA) yet`
    );
  }

  const transactionBase64 = buildSolanaSplTransferCheckedTx({
    fromAddress: senderAddress,
    sourceAta: srcInfo.pubkey,
    mintAddress: mint,
    destAta: dstInfo.pubkey,
    amountAtomic,
    decimals: Number(token.decimals ?? 6),
    tokenProgramId: srcInfo.programId || SPL_TOKEN_PROGRAM_ID,
    recentBlockhash,
  });

  return {
    transactionBase64,
    blockhash: recentBlockhash,
    tokenProgramId: srcInfo.programId,
  };
}

function getTronEndpoints(chain) {
  const list = Array.isArray(chain?.rpc_urls) ? chain.rpc_urls.map((u) => String(u).replace(/\/+$/, '')) : [];
  if (!list.includes('https://api.trongrid.io')) list.push('https://api.trongrid.io');
  return list.filter(Boolean);
}

/**
 * Build an unsigned TRON TRX or TRC-20 transaction and enforce OWASP A08 integrity:
 * sha256(raw_data_hex) MUST equal txID bit-for-bit before signing.
 */
export async function buildAndVerifyTronWithdrawalTransaction({
  chain,
  token,
  senderAddress,
  recipientAddress,
  amountAtomic,
}) {
  const bases = getTronEndpoints(chain);
  const apiKey = String(process.env.TRONGRID_API_KEY || '').trim();
  const headers = {
    'Content-Type': 'application/json',
    ...(apiKey ? { 'TRON-PRO-API-KEY': apiKey } : {}),
  };

  const isNative = token?.is_native || String(token?.contract_address || '').toLowerCase() === 'native';
  let rawTx = null;
  let lastErr = null;

  for (const base of bases) {
    try {
      if (isNative) {
        const res = await fetchJsonTimeout(
          `${base}/wallet/createtransaction`,
          {
            method: 'POST',
            headers,
            body: JSON.stringify({
              owner_address: senderAddress,
              to_address: recipientAddress,
              amount: Number(amountAtomic),
              visible: true,
            }),
          },
          6500
        );
        if (res?.txID && res?.raw_data_hex) {
          rawTx = res;
          break;
        }
        throw new Error(res?.Error || 'TRON createtransaction returned empty tx');
      }

      const recTronHex = tronBase58ToHex(recipientAddress);
      if (!recTronHex) throw new Error('Invalid TRON Base58 recipient address');
      const abiRecipient = recTronHex.slice(2).padStart(64, '0');
      const abiAmount = BigInt(String(amountAtomic)).toString(16).padStart(64, '0');

      const res = await fetchJsonTimeout(
        `${base}/wallet/triggersmartcontract`,
        {
          method: 'POST',
          headers,
          body: JSON.stringify({
            owner_address: senderAddress,
            contract_address: String(token.contract_address).trim(),
            function_selector: 'transfer(address,uint256)',
            parameter: `${abiRecipient}${abiAmount}`,
            fee_limit: 50_000_000,
            call_value: 0,
            visible: true,
          }),
        },
        6500
      );
      if (res?.transaction?.txID && res?.transaction?.raw_data_hex) {
        rawTx = res.transaction;
        break;
      }
      throw new Error(res?.result?.message || 'TRON triggersmartcontract failed');
    } catch (e) {
      lastErr = e;
    }
  }

  if (!rawTx) {
    throw lastErr || new Error('Failed to construct TRON transaction');
  }

  const computedTxId = crypto
    .createHash('sha256')
    .update(Buffer.from(String(rawTx.raw_data_hex), 'hex'))
    .digest('hex')
    .toLowerCase();

  if (computedTxId !== String(rawTx.txID).toLowerCase()) {
    throw new Error('TRON raw_data_hex SHA-256 mismatch with txID (integrity check failed)');
  }

  return { txID: computedTxId, rawTx };
}

export async function broadcastSignedTronTransaction({ chain, signedTx }) {
  const bases = getTronEndpoints(chain);
  const apiKey = String(process.env.TRONGRID_API_KEY || '').trim();
  const headers = {
    'Content-Type': 'application/json',
    ...(apiKey ? { 'TRON-PRO-API-KEY': apiKey } : {}),
  };

  let lastErr = null;
  for (const base of bases) {
    try {
      const res = await fetchJsonTimeout(
        `${base}/wallet/broadcasttransaction`,
        {
          method: 'POST',
          headers,
          body: JSON.stringify(signedTx),
        },
        6500
      );
      if (res?.result === true) {
        return { ok: true, txHash: String(res.txid || signedTx.txID) };
      }
      throw new Error(res?.message || res?.code || 'TRON broadcast rejected');
    } catch (e) {
      lastErr = e;
    }
  }
  throw lastErr || new Error('Failed to broadcast TRON transaction');
}

export const GAS_SPONSOR_MIN_USD = 0.05;
export const GAS_SPONSOR_MARKUP = 1.15;
export const GAS_SPONSOR_MAX_USD = 5.0;
export const SUPPORTED_SERVER_WITHDRAW_FAMILIES = ['evm', 'solana', 'tron', 'bitcoin'];

// ----------------------------------------------------------------------------
// Bitcoin Native SegWit (P2WPKH BIP-143) Pure Builder & Low-S DER Encoder
// ----------------------------------------------------------------------------

const BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32_GENERATORS = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
const SECP256K1_N = BigInt('0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141');
const SECP256K1_HALF_N = SECP256K1_N >> 1n;

function sha256Buf(buf) {
  return crypto.createHash('sha256').update(buf).digest();
}

function hash256Buf(buf) {
  return sha256Buf(sha256Buf(buf));
}

function hash160Buf(buf) {
  return crypto.createHash('ripemd160').update(sha256Buf(buf)).digest();
}

function bech32Polymod(values) {
  let chk = 1;
  for (const v of values) {
    const top = chk >> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i += 1) {
      if ((top >> i) & 1) chk ^= BECH32_GENERATORS[i];
    }
  }
  return chk;
}

function bech32HrpExpand(hrp) {
  const ret = [];
  for (let i = 0; i < hrp.length; i += 1) ret.push(hrp.charCodeAt(i) >> 5);
  ret.push(0);
  for (let i = 0; i < hrp.length; i += 1) ret.push(hrp.charCodeAt(i) & 31);
  return ret;
}

function convertBits(data, fromBits, toBits, pad = false) {
  let acc = 0;
  let bits = 0;
  const ret = [];
  const maxv = (1 << toBits) - 1;
  for (const value of data) {
    if (value < 0 || value >> fromBits !== 0) return null;
    acc = (acc << fromBits) | value;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      ret.push((acc >> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) ret.push((acc << (toBits - bits)) & maxv);
  } else if (bits >= fromBits || (acc << (toBits - bits)) & maxv) {
    return null;
  }
  return ret;
}

function decodeBech32Segwit(address) {
  const clean = String(address || '').trim().toLowerCase();
  const pos = clean.lastIndexOf('1');
  if (pos < 1 || pos + 7 > clean.length) return null;
  const hrp = clean.slice(0, pos);
  if (hrp !== 'bc' && hrp !== 'tb' && hrp !== 'bcrt') return null;

  const data = [];
  for (let i = pos + 1; i < clean.length; i += 1) {
    const idx = BECH32_CHARSET.indexOf(clean[i]);
    if (idx === -1) return null;
    data.push(idx);
  }

  const polymod = bech32Polymod([...bech32HrpExpand(hrp), ...data]);
  const witnessVersion = data[0];
  if (witnessVersion > 16) return null;
  const expectedConst = witnessVersion === 0 ? 1 : 0x2bc830a3;
  if (polymod !== expectedConst) return null;

  const program = convertBits(data.slice(1, -6), 5, 8, false);
  if (!program || program.length < 2 || program.length > 40) return null;
  if (witnessVersion === 0 && program.length !== 20 && program.length !== 32) return null;
  if (witnessVersion === 1 && program.length !== 32) return null;

  return { hrp, witnessVersion, program: Buffer.from(program) };
}

/**
 * Decode a Bitcoin address (Bech32 P2WPKH/P2WSH, Bech32m P2TR, Base58 P2PKH/P2SH) to scriptPubKey Buffer.
 */
export function decodeBitcoinAddressToScriptPubKey(address) {
  const raw = String(address || '').trim();
  const segwit = decodeBech32Segwit(raw);
  if (segwit) {
    const opVer = segwit.witnessVersion === 0 ? 0x00 : 0x50 + segwit.witnessVersion;
    return Buffer.concat([Buffer.from([opVer, segwit.program.length]), segwit.program]);
  }

  const payload = decodeBase58Check(raw);
  if (payload && payload.length === 21) {
    const ver = payload[0];
    const hash20 = payload.subarray(1);
    if (ver === 0x00 || ver === 0x6f) {
      return Buffer.concat([Buffer.from([0x76, 0xa9, 0x14]), hash20, Buffer.from([0x88, 0xac])]);
    }
    if (ver === 0x05 || ver === 0xc4) {
      return Buffer.concat([Buffer.from([0xa9, 0x14]), hash20, Buffer.from([0x87])]);
    }
  }
  throw new Error(`Unsupported or invalid Bitcoin destination address: ${raw}`);
}

function encodeDerInt(numBigInt) {
  let hex = numBigInt.toString(16);
  if (hex.length % 2 === 1) hex = `0${hex}`;
  let bytes = Buffer.from(hex, 'hex');
  while (bytes.length > 1 && bytes[0] === 0x00) {
    bytes = bytes.subarray(1);
  }
  if (bytes[0] & 0x80) {
    bytes = Buffer.concat([Buffer.from([0x00]), bytes]);
  }
  return bytes;
}

/**
 * Convert 64-byte secp256k1 raw signature (r || s) into canonical low-S DER + SIGHASH_ALL (0x01).
 */
export function encodeCanonicalDerSignature(raw64Hex) {
  const clean = String(raw64Hex || '').trim().replace(/^0x/i, '');
  if (!/^[0-9a-fA-F]{128}$/.test(clean)) {
    throw new Error('Expected 64-byte hex signature (r || s) for Bitcoin DER encoding');
  }
  const r = BigInt(`0x${clean.slice(0, 64)}`);
  let s = BigInt(`0x${clean.slice(64, 128)}`);
  if (r <= 0n || r >= SECP256K1_N || s <= 0n || s >= SECP256K1_N) {
    throw new Error('secp256k1 signature scalar out of curve order bounds');
  }
  if (s > SECP256K1_HALF_N) {
    s = SECP256K1_N - s;
  }
  const rDer = encodeDerInt(r);
  const sDer = encodeDerInt(s);
  const body = Buffer.concat([
    Buffer.from([0x02, rDer.length]),
    rDer,
    Buffer.from([0x02, sDer.length]),
    sDer,
  ]);
  return Buffer.concat([Buffer.from([0x30, body.length]), body, Buffer.from([0x01])]);
}

function normalizeCompressedPubkey(pubkeyHex) {
  const clean = String(pubkeyHex || '').trim().replace(/^0x/i, '');
  if (/^(02|03)[0-9a-fA-F]{64}$/.test(clean)) {
    return Buffer.from(clean, 'hex');
  }
  if (/^04[0-9a-fA-F]{128}$/.test(clean)) {
    const xHex = clean.slice(2, 66);
    const yBig = BigInt(`0x${clean.slice(66)}`);
    const prefix = yBig % 2n === 0n ? '02' : '03';
    return Buffer.from(`${prefix}${xHex}`, 'hex');
  }
  throw new Error('Valid 33-byte compressed secp256k1 public key is required for Bitcoin signing');
}

function writeVarInt(n) {
  const num = Number(n);
  if (num < 0xfd) return Buffer.from([num]);
  if (num <= 0xffff) {
    const b = Buffer.alloc(3);
    b[0] = 0xfd;
    b.writeUInt16LE(num, 1);
    return b;
  }
  const b = Buffer.alloc(5);
  b[0] = 0xfe;
  b.writeUInt32LE(num, 1);
  return b;
}

function u64Le(val) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(val), 0);
  return b;
}

function u32Le(val) {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(Number(val) >>> 0, 0);
  return b;
}

/**
 * Pure deterministic Native SegWit (P2WPKH) BIP-143 transaction & sighash builder.
 */
export function buildBitcoinSegwitUnsignedTx({
  utxos = [],
  senderAddress,
  senderPubkeyHex,
  recipientAddress,
  amountSats,
  feeRateSatPerVb = 10,
}) {
  const compressedPubkey = normalizeCompressedPubkey(senderPubkeyHex);
  const senderSpk = decodeBitcoinAddressToScriptPubKey(senderAddress);
  const recipientSpk = decodeBitcoinAddressToScriptPubKey(recipientAddress);

  const pubkeyHash = hash160Buf(compressedPubkey);
  const expectedSenderSpk = Buffer.concat([Buffer.from([0x00, 0x14]), pubkeyHash]);
  if (!senderSpk.equals(expectedSenderSpk)) {
    throw new Error('Bitcoin sender address does not match Privy P2WPKH public key');
  }

  const targetSats = BigInt(String(amountSats || '0'));
  if (targetSats < 546n) {
    throw new Error('Bitcoin withdrawal amount is below dust threshold (546 sats)');
  }

  const rate = Math.max(1, Math.min(500, Math.ceil(Number(feeRateSatPerVb) || 10)));
  const sortedUtxos = [...(utxos || [])]
    .filter((u) => u && u.txid && u.vout !== undefined && BigInt(String(u.value || 0)) > 0n)
    .sort((a, b) => {
      const diff = BigInt(b.value) - BigInt(a.value);
      return diff > 0n ? 1 : diff < 0n ? -1 : 0;
    });

  const selected = [];
  let totalIn = 0n;
  let finalFee = 0n;
  let changeSats = 0n;

  for (const u of sortedUtxos) {
    selected.push({
      txid: String(u.txid).trim().toLowerCase(),
      vout: Number(u.vout),
      value: BigInt(String(u.value)),
    });
    totalIn += BigInt(String(u.value));

    const vsize2Out = BigInt(11 + selected.length * 68 + 2 * 34);
    const fee2Out = vsize2Out * BigInt(rate);
    if (totalIn >= targetSats + fee2Out) {
      const rem = totalIn - targetSats - fee2Out;
      if (rem >= 546n) {
        finalFee = fee2Out;
        changeSats = rem;
      } else {
        const vsize1Out = BigInt(11 + selected.length * 68 + 34);
        finalFee = totalIn - targetSats;
        changeSats = 0n;
        if (finalFee < vsize1Out * BigInt(rate)) continue;
      }
      break;
    }
  }

  if (selected.length === 0 || finalFee === 0n || totalIn < targetSats + finalFee) {
    const vsizeMin = BigInt(11 + Math.max(1, selected.length) * 68 + 34) * BigInt(rate);
    throw new Error(
      `Insufficient Bitcoin balance (${totalIn.toString()} sats available, need ${(targetSats + vsizeMin).toString()} sats incl. fee)`
    );
  }

  const outputs = [{ value: targetSats, scriptPubKey: recipientSpk }];
  if (changeSats >= 546n) {
    outputs.push({ value: changeSats, scriptPubKey: senderSpk });
  }

  const prevoutsBuf = Buffer.concat(
    selected.map((inp) => Buffer.concat([Buffer.from(inp.txid, 'hex').reverse(), u32Le(inp.vout)]))
  );
  const hashPrevouts = hash256Buf(prevoutsBuf);
  const sequenceBuf = Buffer.concat(selected.map(() => u32Le(0xfffffffd)));
  const hashSequence = hash256Buf(sequenceBuf);
  const outputsBuf = Buffer.concat(
    outputs.map((out) => Buffer.concat([u64Le(out.value), writeVarInt(out.scriptPubKey.length), out.scriptPubKey]))
  );
  const hashOutputs = hash256Buf(outputsBuf);
  const scriptCode = Buffer.concat([Buffer.from([0x19, 0x76, 0xa9, 0x14]), pubkeyHash, Buffer.from([0x88, 0xac])]);

  const sighashes = selected.map((inp) => {
    const outpoint = Buffer.concat([Buffer.from(inp.txid, 'hex').reverse(), u32Le(inp.vout)]);
    const preimage = Buffer.concat([
      u32Le(2),
      hashPrevouts,
      hashSequence,
      outpoint,
      scriptCode,
      u64Le(inp.value),
      u32Le(0xfffffffd),
      hashOutputs,
      u32Le(0),
      u32Le(1), // SIGHASH_ALL
    ]);
    return hash256Buf(preimage).toString('hex');
  });

  return {
    inputs: selected.map((i) => ({ txid: i.txid, vout: i.vout, value: i.value.toString(10) })),
    outputs: outputs.map((o) => ({ value: o.value.toString(10), scriptPubKeyHex: o.scriptPubKey.toString('hex') })),
    feeSats: finalFee.toString(10),
    changeSats: changeSats.toString(10),
    sighashes,
  };
}

/**
 * Assemble SegWit v0 signed raw transaction hex and compute canonical non-witness TXID.
 */
export function finalizeBitcoinSegwitTx({ unsigned, signaturesHex = [], senderPubkeyHex }) {
  const pubkey = normalizeCompressedPubkey(senderPubkeyHex);
  if (!unsigned?.inputs?.length || signaturesHex.length !== unsigned.inputs.length) {
    throw new Error('Signature count mismatch while finalizing Bitcoin SegWit transaction');
  }

  const inputsBuf = Buffer.concat([
    writeVarInt(unsigned.inputs.length),
    ...unsigned.inputs.map((inp) =>
      Buffer.concat([
        Buffer.from(inp.txid, 'hex').reverse(),
        u32Le(inp.vout),
        Buffer.from([0x00]), // empty scriptSig for P2WPKH
        u32Le(0xfffffffd),
      ])
    ),
  ]);

  const outputsBuf = Buffer.concat([
    writeVarInt(unsigned.outputs.length),
    ...unsigned.outputs.map((out) => {
      const spk = Buffer.from(out.scriptPubKeyHex, 'hex');
      return Buffer.concat([u64Le(out.value), writeVarInt(spk.length), spk]);
    }),
  ]);

  const witnessesBuf = Buffer.concat(
    signaturesHex.map((sigHex) => {
      const derSig = encodeCanonicalDerSignature(sigHex);
      return Buffer.concat([
        Buffer.from([0x02]),
        writeVarInt(derSig.length),
        derSig,
        writeVarInt(pubkey.length),
        pubkey,
      ]);
    })
  );

  const nonWitnessRaw = Buffer.concat([u32Le(2), inputsBuf, outputsBuf, u32Le(0)]);
  const txid = Buffer.from(hash256Buf(nonWitnessRaw)).reverse().toString('hex');
  const fullWitnessRaw = Buffer.concat([
    u32Le(2),
    Buffer.from([0x00, 0x01]),
    inputsBuf,
    outputsBuf,
    witnessesBuf,
    u32Le(0),
  ]);

  return { txid, rawTxHex: fullWitnessRaw.toString('hex') };
}

export async function fetchBitcoinUtxosAndFeeRate({ senderAddress, isTestnet = false }) {
  const bases = isTestnet
    ? ['https://mempool.space/testnet/api', 'https://blockstream.info/testnet/api']
    : ['https://mempool.space/api', 'https://blockstream.info/api'];

  let lastErr = null;
  for (const base of bases) {
    try {
      const [utxos, fees] = await Promise.all([
        fetchJsonTimeout(`${base}/address/${encodeURIComponent(senderAddress)}/utxo`, {}, 6500),
        fetchJsonTimeout(`${base}/v1/fees/recommended`, {}, 4500).catch(() => ({ halfHourFee: 10 })),
      ]);
      if (Array.isArray(utxos)) {
        const feeRateSatPerVb = Math.max(2, Number(fees?.halfHourFee || fees?.fastestFee || 10));
        return { utxos, feeRateSatPerVb };
      }
    } catch (e) {
      lastErr = e;
    }
  }
  throw lastErr || new Error('Failed to fetch Bitcoin UTXOs');
}

export async function broadcastBitcoinRawTx({ rawTxHex, isTestnet = false }) {
  const bases = isTestnet
    ? ['https://mempool.space/testnet/api', 'https://blockstream.info/testnet/api']
    : ['https://mempool.space/api', 'https://blockstream.info/api'];

  let lastErr = null;
  for (const base of bases) {
    try {
      const resp = await fetch(`${base}/tx`, {
        method: 'POST',
        headers: { 'Content-Type': 'text/plain' },
        body: String(rawTxHex || '').trim(),
      });
      const text = (await resp.text()).trim();
      if (resp.ok && /^[0-9a-fA-F]{64}$/.test(text)) {
        return { ok: true, txid: text.toLowerCase() };
      }
      throw new Error(text || `Bitcoin broadcast HTTP ${resp.status}`);
    } catch (e) {
      lastErr = e;
    }
  }
  throw lastErr || new Error('Failed to broadcast Bitcoin transaction');
}

/**
 * Pure server-side Paymaster fee pricing calculator.
 * Enforces a $0.05 USD floor, +15% markup, and a $5.00 USD hard safety cap against gas spikes.
 */
export function calculateSponsoredGasChargeUsd({ estimatedNativeFee, nativeTokenUsdPrice }) {
  const feeNum = Number(estimatedNativeFee || 0);
  const priceNum = Number(nativeTokenUsdPrice || 0);
  if (!Number.isFinite(feeNum) || feeNum <= 0 || !Number.isFinite(priceNum) || priceNum <= 0) {
    return {
      rawGasUsd: 0,
      chargeUsd: GAS_SPONSOR_MIN_USD,
      exceededCap: false,
      usedMinimumFloor: true,
    };
  }
  const rawGasUsd = Number((feeNum * priceNum).toFixed(6));
  const withMarkup = Number((rawGasUsd * GAS_SPONSOR_MARKUP).toFixed(4));
  if (withMarkup > GAS_SPONSOR_MAX_USD) {
    return {
      rawGasUsd,
      chargeUsd: GAS_SPONSOR_MAX_USD,
      exceededCap: true,
      usedMinimumFloor: false,
    };
  }
  const chargeUsd = Math.max(GAS_SPONSOR_MIN_USD, withMarkup);
  return {
    rawGasUsd,
    chargeUsd: Number(chargeUsd.toFixed(4)),
    exceededCap: false,
    usedMinimumFloor: withMarkup < GAS_SPONSOR_MIN_USD,
  };
}

/**
 * Live network gas & Phase 1.5 Paymaster eligibility estimator.
 */
export async function estimateLiveWithdrawalGas({
  chain,
  token,
  senderAddress = '',
  recipientAddress = '',
  amountAtomic = '0',
}) {
  const fam = String(chain?.family || '').toLowerCase();
  const nativeSymbol = String(chain?.native_symbol || 'ETH').toUpperCase();
  const isNative = Boolean(token?.is_native || String(token?.contract_address || '').toLowerCase() === 'native');
  const sponsorEligible = isGasSponsorshipSupported(chain);
  const baseHint = estimateNativeGasRequirement({
    family: fam,
    chainSlug: chain?.slug || '',
    nativeSymbol,
    isNativeToken: isNative,
  });

  if (fam === 'evm') {
    const urls = buildEvmRpcUrls(chain);
    let gasPriceWei = 0n;
    let gasLimit = isNative ? 21_000n : 65_000n;
    for (const url of urls) {
      try {
        const gpHex = await jsonRpc(url, 'eth_gasPrice', [], {}, 3500);
        if (gpHex) {
          gasPriceWei = BigInt(gpHex);
          if (senderAddress && recipientAddress && BigInt(String(amountAtomic || '0')) > 0n) {
            const txReq = buildEvmWithdrawalTransaction({ token, recipientAddress, amountAtomic });
            const estHex = await jsonRpc(
              url,
              'eth_estimateGas',
              [{ from: senderAddress, ...txReq }],
              {},
              3500
            ).catch(() => null);
            if (estHex) {
              gasLimit = (BigInt(estHex) * 120n) / 100n;
            }
          }
          break;
        }
      } catch {
        // try next RPC
      }
    }

    const feeWei = gasPriceWei > 0n ? gasPriceWei * gasLimit : 0n;
    const feeStr = feeWei > 0n ? atomicToDecimalString(feeWei.toString(10), 18, true) : '';
    const nativeTokenUsdPrice = sponsorEligible
      ? await getTokenUsdPrice({ symbol: nativeSymbol, is_stablecoin: false }).catch(() => 0)
      : 0;
    const sponsorCharge = sponsorEligible
      ? calculateSponsoredGasChargeUsd({ estimatedNativeFee: feeStr, nativeTokenUsdPrice })
      : null;

    return {
      ...baseHint,
      sponsorEligible,
      gasLimit: gasLimit.toString(10),
      gasPriceWei: gasPriceWei.toString(10),
      estimatedNativeFee: feeStr,
      nativeTokenUsdPrice,
      sponsorCharge,
      estimatedFeeText: feeStr
        ? `Live Est. Gas: ~${Number(feeStr).toFixed(6)} ${nativeSymbol}${
            sponsorCharge ? ` (Paymaster ~$${sponsorCharge.chargeUsd.toFixed(2)} Credit)` : ''
          }`
        : `${baseHint.estimatedFeeText}${
            sponsorCharge ? ` (Paymaster ~$${sponsorCharge.chargeUsd.toFixed(2)} Credit)` : ''
          }`,
    };
  }

  if (fam === 'solana') {
    const nativeTokenUsdPrice = sponsorEligible
      ? await getTokenUsdPrice({ symbol: 'SOL', is_stablecoin: false }).catch(() => 185)
      : 0;
    const sponsorCharge = sponsorEligible
      ? calculateSponsoredGasChargeUsd({ estimatedNativeFee: '0.000005', nativeTokenUsdPrice })
      : null;
    return {
      ...baseHint,
      sponsorEligible,
      estimatedNativeFee: '0.000005',
      nativeTokenUsdPrice,
      sponsorCharge,
      estimatedFeeText: `Est. Fee: ~0.000005 SOL (Paymaster ~$${(sponsorCharge?.chargeUsd ?? GAS_SPONSOR_MIN_USD).toFixed(2)} Credit)`,
    };
  }

  return {
    ...baseHint,
    sponsorEligible: false,
    estimatedNativeFee: '',
    nativeTokenUsdPrice: 0,
    sponsorCharge: null,
  };
}

