import crypto from 'node:crypto';
import { canonicalizeJsonRfc8785 } from './privy.js';
import { isValidWalletAddress } from './validation.js';

export const DEFAULT_WALLET_POLICY = Object.freeze({
  require_2fa_withdrawal: true,
  require_passkey_withdrawal: true,
  per_tx_limit_usd: 1000,
  daily_limit_usd: 3000,
  allowlist_only: false,
  allowlist_addresses: [],
  pending_policy_change: null,
  export_cooldown_hours: 24,
  recovery_timelock_hours: 48,
});

export function normalizeAllowlistEntries(rawList) {
  if (!Array.isArray(rawList)) return [];
  const out = [];
  const seen = new Set();
  for (const item of rawList) {
    if (!item || typeof item !== 'object') continue;
    const family = String(item.family || '').trim().toLowerCase();
    const address = String(item.address || '').trim();
    const label = String(item.label || '').trim().slice(0, 60);
    if (!family || !address || !isValidWalletAddress(family, address)) continue;
    const normKey = `${family}:${family === 'evm' ? address.toLowerCase() : address}`;
    if (seen.has(normKey)) continue;
    seen.add(normKey);
    out.push({ family, address, label });
  }
  return out.slice(0, 50);
}

export function normalizePolicy(row = null) {
  const r = row && typeof row === 'object' ? row : {};
  return {
    require_2fa_withdrawal:
      r.require_2fa_withdrawal === undefined ? DEFAULT_WALLET_POLICY.require_2fa_withdrawal : Boolean(r.require_2fa_withdrawal),
    require_passkey_withdrawal:
      r.require_passkey_withdrawal === undefined ? DEFAULT_WALLET_POLICY.require_passkey_withdrawal : Boolean(r.require_passkey_withdrawal),
    per_tx_limit_usd:
      Number.isFinite(Number(r.per_tx_limit_usd)) && Number(r.per_tx_limit_usd) >= 0
        ? Number(r.per_tx_limit_usd)
        : DEFAULT_WALLET_POLICY.per_tx_limit_usd,
    daily_limit_usd:
      Number.isFinite(Number(r.daily_limit_usd)) && Number(r.daily_limit_usd) >= 0
        ? Number(r.daily_limit_usd)
        : DEFAULT_WALLET_POLICY.daily_limit_usd,
    allowlist_only: Boolean(r.allowlist_only),
    allowlist_addresses: normalizeAllowlistEntries(r.allowlist_addresses),
    pending_policy_change: r.pending_policy_change || null,
    export_cooldown_hours:
      Number.isInteger(Number(r.export_cooldown_hours)) && Number(r.export_cooldown_hours) >= 1
        ? Number(r.export_cooldown_hours)
        : DEFAULT_WALLET_POLICY.export_cooldown_hours,
    recovery_timelock_hours:
      Number.isInteger(Number(r.recovery_timelock_hours)) && Number(r.recovery_timelock_hours) >= 24
        ? Number(r.recovery_timelock_hours)
        : DEFAULT_WALLET_POLICY.recovery_timelock_hours,
  };
}

function allowlistKey(entry) {
  const fam = String(entry?.family || '').toLowerCase();
  const addr = String(entry?.address || '').trim();
  return `${fam}:${fam === 'evm' ? addr.toLowerCase() : addr}`;
}

/**
 * Separate policy changes into:
 * - immediate tightening (lowering caps, turning ON 2FA / Passkey / allowlist, removing allowlist items)
 * - 24h time-locked loosening (raising caps, turning OFF protections, adding allowlist items when allowlist_only is ON)
 */
export function classifyPolicyChange(currentPolicy, patch) {
  const cur = normalizePolicy(currentPolicy);
  const immediatePatch = {};
  const delayedPatch = {};
  const delayedReasons = [];

  if (patch.per_tx_limit_usd !== undefined) {
    const nextVal = Math.max(0, Number(patch.per_tx_limit_usd));
    if (!Number.isFinite(nextVal)) throw new Error('Invalid per_tx_limit_usd');
    if (nextVal > cur.per_tx_limit_usd) {
      delayedPatch.per_tx_limit_usd = nextVal;
      delayedReasons.push(`Increase per-tx limit $${cur.per_tx_limit_usd} -> $${nextVal}`);
    } else if (nextVal < cur.per_tx_limit_usd) {
      immediatePatch.per_tx_limit_usd = nextVal;
    }
  }

  if (patch.daily_limit_usd !== undefined) {
    const nextVal = Math.max(0, Number(patch.daily_limit_usd));
    if (!Number.isFinite(nextVal)) throw new Error('Invalid daily_limit_usd');
    if (nextVal > cur.daily_limit_usd) {
      delayedPatch.daily_limit_usd = nextVal;
      delayedReasons.push(`Increase daily limit $${cur.daily_limit_usd} -> $${nextVal}`);
    } else if (nextVal < cur.daily_limit_usd) {
      immediatePatch.daily_limit_usd = nextVal;
    }
  }

  for (const flag of ['require_2fa_withdrawal', 'require_passkey_withdrawal', 'allowlist_only']) {
    if (patch[flag] !== undefined) {
      const nextBool = Boolean(patch[flag]);
      if (cur[flag] && !nextBool) {
        delayedPatch[flag] = false;
        delayedReasons.push(`Disable ${flag}`);
      } else if (!cur[flag] && nextBool) {
        immediatePatch[flag] = true;
      }
    }
  }

  if (patch.export_cooldown_hours !== undefined) {
    const nextH = Math.min(168, Math.max(1, Math.trunc(Number(patch.export_cooldown_hours))));
    if (nextH < cur.export_cooldown_hours) {
      delayedPatch.export_cooldown_hours = nextH;
      delayedReasons.push(`Shorten export cooldown ${cur.export_cooldown_hours}h -> ${nextH}h`);
    } else if (nextH > cur.export_cooldown_hours) {
      immediatePatch.export_cooldown_hours = nextH;
    }
  }

  if (patch.recovery_timelock_hours !== undefined) {
    const nextH = Math.min(336, Math.max(24, Math.trunc(Number(patch.recovery_timelock_hours))));
    if (nextH < cur.recovery_timelock_hours) {
      delayedPatch.recovery_timelock_hours = nextH;
      delayedReasons.push(`Shorten recovery timelock ${cur.recovery_timelock_hours}h -> ${nextH}h`);
    } else if (nextH > cur.recovery_timelock_hours) {
      immediatePatch.recovery_timelock_hours = nextH;
    }
  }

  if (patch.allowlist_addresses !== undefined) {
    const normalizedNext = normalizeAllowlistEntries(patch.allowlist_addresses);
    const curSet = new Set(cur.allowlist_addresses.map(allowlistKey));
    const added = normalizedNext.filter((e) => !curSet.has(allowlistKey(e)));
    if (cur.allowlist_only && added.length > 0) {
      delayedPatch.allowlist_addresses = normalizedNext;
      delayedReasons.push(`Add ${added.length} allowlist destination(s) while allowlist_only is active`);
    } else {
      immediatePatch.allowlist_addresses = normalizedNext;
    }
  }

  return {
    immediatePatch,
    delayedPatch,
    requiresTimelock: Object.keys(delayedPatch).length > 0,
    timelockHours: 24,
    delayedReasons,
  };
}

/**
 * Fail-closed server-side policy evaluator invoked before preparing OR co-signing any withdrawal.
 */
export function evaluateWithdrawalPolicy({
  policy,
  dailySpentUsd = 0,
  amountUsd,
  family,
  chainSlug = '',
  recipientAddress,
  isAal2 = false,
  hasVerifiedPasskey = false,
}) {
  const pol = normalizePolicy(policy);
  const valUsd = Number(amountUsd);
  const spent = Math.max(0, Number(dailySpentUsd || 0));

  if (!Number.isFinite(valUsd) || valUsd <= 0) {
    return { allowed: false, code: 'invalid_amount', reason: 'Withdrawal USD value must be positive' };
  }

  const validationKey = String(family || '').toLowerCase() === 'utxo' && chainSlug ? chainSlug : family;
  if (!isValidWalletAddress(validationKey, recipientAddress)) {
    return { allowed: false, code: 'invalid_recipient', reason: `Invalid ${validationKey} recipient address` };
  }

  if (pol.require_2fa_withdrawal && !isAal2) {
    return {
      allowed: false,
      code: 'mfa_aal2_required',
      reason: 'Supabase TOTP 2FA (aal2) session verification is required for withdrawals',
    };
  }

  if (pol.require_passkey_withdrawal && !hasVerifiedPasskey) {
    return {
      allowed: false,
      code: 'passkey_required',
      reason: 'A verified WebAuthn Passkey assertion is required for withdrawals',
    };
  }

  if (valUsd > pol.per_tx_limit_usd) {
    return {
      allowed: false,
      code: 'per_tx_limit_exceeded',
      reason: `Withdrawal $${valUsd.toFixed(2)} exceeds per-transaction limit ($${pol.per_tx_limit_usd.toFixed(2)})`,
    };
  }

  const remainingDailyUsd = Math.max(0, pol.daily_limit_usd - spent);
  if (spent + valUsd > pol.daily_limit_usd) {
    return {
      allowed: false,
      code: 'daily_limit_exceeded',
      reason: `Withdrawal $${valUsd.toFixed(2)} exceeds remaining 24h daily limit ($${remainingDailyUsd.toFixed(2)} left of $${pol.daily_limit_usd.toFixed(2)})`,
      remainingDailyUsd,
    };
  }

  if (pol.allowlist_only) {
    const famLower = String(family || '').toLowerCase();
    const recClean = String(recipientAddress || '').trim();
    const matched = pol.allowlist_addresses.some((entry) => {
      if (entry.family !== famLower && entry.family !== String(chainSlug || '').toLowerCase()) {
        return false;
      }
      if (famLower === 'evm') {
        return entry.address.toLowerCase() === recClean.toLowerCase();
      }
      return entry.address === recClean;
    });
    if (!matched) {
      return {
        allowed: false,
        code: 'recipient_not_allowlisted',
        reason: 'Destination address is not in your approved withdrawal allowlist',
      };
    }
  }

  return {
    allowed: true,
    code: 'approved',
    reason: 'Policy check passed',
    remainingDailyUsd: Math.max(0, pol.daily_limit_usd - (spent + valUsd)),
  };
}

export function computeCanonicalTxHash(payloadObj) {
  const canonical = canonicalizeJsonRfc8785(payloadObj && typeof payloadObj === 'object' ? payloadObj : {});
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

/**
 * Inspect unsigned transaction fields & verify they strictly match the user-approved intent
 * (including ERC-20 transfer calldata decoding and Tier-1 raw byte-to-hash binding).
 * Fails closed on any mismatch or malformed payload.
 */
export function parseAndVerifyUnsignedTx({
  family,
  unsignedTx,
  expectedRecipient,
  expectedAmountAtomic,
  tokenContract = 'native',
}) {
  const fam = String(family || '').trim().toLowerCase();
  const tx = unsignedTx && typeof unsignedTx === 'object' ? unsignedTx : null;
  if (!tx) {
    return { valid: false, error: 'Missing unsignedTx payload' };
  }
  const expAtomic = BigInt(String(expectedAmountAtomic || '0'));
  if (expAtomic <= 0n) {
    return { valid: false, error: 'Withdrawal atomic amount must be positive' };
  }
  const rec = String(expectedRecipient || '').trim();
  const contract = String(tokenContract || 'native').trim();

  if (fam === 'evm') {
    const to = String(tx.to || '').trim().toLowerCase();
    const data = String(tx.data || '0x').trim().toLowerCase();
    const value = BigInt(String(tx.value || '0'));

    if (!contract || contract.toLowerCase() === 'native') {
      if (to !== rec.toLowerCase()) {
        return { valid: false, error: 'EVM native tx recipient does not match approved destination' };
      }
      if (value !== expAtomic) {
        return { valid: false, error: 'EVM native tx value does not match approved amount' };
      }
      if (data !== '0x' && data !== '') {
        return { valid: false, error: 'Native EVM transfer must not include unexpected calldata' };
      }
      return { valid: true, hashToSign: '', canonicalHash: computeCanonicalTxHash(tx) };
    }

    // ERC-20 transfer(address,uint256): 0xa9059cbb + 64-hex addr + 64-hex amount
    if (to !== contract.toLowerCase()) {
      return { valid: false, error: 'ERC-20 contract target does not match approved token contract' };
    }
    if (value !== 0n) {
      return { valid: false, error: 'ERC-20 token transfer must have value=0' };
    }
    if (!/^0xa9059cbb[0-9a-f]{128}$/.test(data)) {
      return { valid: false, error: 'Malformed ERC-20 transfer calldata' };
    }
    const decodedTo = `0x${data.slice(10 + 24, 10 + 64)}`;
    const decodedAmount = BigInt(`0x${data.slice(10 + 64, 10 + 128)}`);
    if (decodedTo !== rec.toLowerCase()) {
      return { valid: false, error: 'ERC-20 calldata recipient mismatch' };
    }
    if (decodedAmount !== expAtomic) {
      return { valid: false, error: 'ERC-20 calldata amount mismatch' };
    }
    return { valid: true, hashToSign: '', canonicalHash: computeCanonicalTxHash(tx) };
  }

  // Tier 1 rawSign chains (Bitcoin, TON, LTC, DOGE, BCH, DASH):
  // Require serialized unsigned tx bytes + re-computed digest === rawHash (prevent hash spoofing).
  if (fam === 'bitcoin' || fam === 'ton' || fam === 'utxo') {
    const serializedHex = String(tx.serializedHex || '').trim().replace(/^0x/i, '').toLowerCase();
    const rawHash = String(tx.rawHash || '').trim().replace(/^0x/i, '').toLowerCase();
    if (!/^[0-9a-f]{16,}$/.test(serializedHex) || serializedHex.length % 2 !== 0) {
      return { valid: false, error: 'Tier-1 rawSign requires serialized unsigned transaction hex bytes' };
    }
    if (!/^[0-9a-f]{64}$/.test(rawHash)) {
      return { valid: false, error: 'Tier-1 rawSign requires a 32-byte digest hash' };
    }

    const bytes = Buffer.from(serializedHex, 'hex');
    const hashAlg = String(tx.hashAlgorithm || 'sha256').toLowerCase();
    const computed =
      hashAlg === 'double_sha256'
        ? crypto
            .createHash('sha256')
            .update(crypto.createHash('sha256').update(bytes).digest())
            .digest('hex')
        : crypto.createHash('sha256').update(bytes).digest('hex');

    if (computed !== rawHash) {
      return { valid: false, error: 'Serialized tx digest mismatch (possible rawHash spoofing blocked)' };
    }

    const txRec = String(tx.to || tx.recipient || '').trim();
    const txAmt = BigInt(String(tx.amountAtomic || '0'));
    if (txRec !== rec || txAmt !== expAtomic) {
      return { valid: false, error: 'Tier-1 transaction intent recipient or amount mismatch' };
    }

    return { valid: true, hashToSign: `0x${computed}`, canonicalHash: computeCanonicalTxHash(tx) };
  }

  // Tier 2 / Tier 3 structured non-EVM chains (Solana, TRON, Sui, Aptos, Stellar, XRP)
  const txRec = String(tx.to || tx.recipient || '').trim();
  const txAmt = BigInt(String(tx.amountAtomic || '0'));
  if (!txRec || txRec !== rec) {
    return { valid: false, error: `${fam.toUpperCase()} recipient does not match approved destination` };
  }
  if (txAmt !== expAtomic) {
    return { valid: false, error: `${fam.toUpperCase()} amount does not match approved amount` };
  }
  if (contract && contract.toLowerCase() !== 'native') {
    const txContract = String(tx.tokenContract || '').trim();
    if (txContract !== contract) {
      return { valid: false, error: `${fam.toUpperCase()} token contract mismatch` };
    }
  }

  return { valid: true, hashToSign: '', canonicalHash: computeCanonicalTxHash(tx) };
}

export function estimateNativeGasRequirement({ family, chainSlug = '', nativeSymbol = 'ETH', isNativeToken = false }) {
  const fam = String(family || '').toLowerCase();
  const sym = String(nativeSymbol || 'ETH').toUpperCase();
  const hints = {
    evm: `Requires small native ${sym} balance on ${chainSlug || 'network'} for gas`,
    solana: 'Requires ~0.00001 - 0.002 SOL (plus ATA rent if new destination)',
    tron: 'Requires ~15-30 TRX (or Energy) for TRC-20 withdrawal',
    sui: 'Requires ~0.003 SUI for gas',
    aptos: 'Requires ~0.002 APT for gas',
    stellar: 'Requires ~0.00001 XLM (plus min 1 XLM reserve)',
    xrp: 'Requires ~0.000012 XRP (plus min 1 XRP reserve)',
    bitcoin: 'Requires BTC miner fee (sat/vB)',
    ton: 'Requires ~0.05 TON for Jetton / native gas',
    utxo: `Requires native ${sym} miner fee`,
  };
  return {
    nativeSymbol: sym,
    estimatedFeeText: hints[fam] || `Requires native ${sym} for network fee`,
    gasWarningRequired: !isNativeToken,
    phase15PaymasterEligible: fam === 'evm' || fam === 'solana',
  };
}
