# Paykub Wallet Security — Public Verifiable Non-Custodial Core

This public security repository allows developers, merchants, and security researchers to audit **Paykub** (`https://paykub.org`) and independently verify that **Paykub NEVER stores, accesses, or can unilaterally transfer funds from any Merchant Embedded Wallet**.

---

## Why Paykub Cannot Touch Your Funds (4 Independent Proofs)

### 1. Client-Side Signing & Export Network Inspection
Inspect `src/lib/passkey.ts` and your browser DevTools (`Network` tab) when unlocking or exporting keys:
- Authentication challenges use WebAuthn hardware/synced Passkeys (`navigator.credentials.create` / `get`) bound to `paykub.org` and exact SHA-256 transaction hashes.
- Private key export runs inside Privy's isolated hardware-backed TEE iframe (`https://auth.privy.io`) via merchant-verified Email OTP / Passkey — private key material **never transits** `api.paykub.org`.

### 2. Zero Key Material in PostgreSQL Schema (`sql/`)
Review `src/sql/012_supabase_auth_aal2.sql`, `013_embedded_wallet_security.sql`, `014_gas_sponsorship_credit_and_wallet_toggle.sql`, and `015_exchange_deposit_book.sql`:
- `merchant_embedded_wallets` stores **only public identifiers**: `privy_user_id`, `privy_key_quorum_id`, public blockchain addresses, compressed public keys, and `is_enabled` / `enabled_wallet_keys`.
- All security tables enforce Supabase Row Level Security (`auth.uid()`) **plus** `AS RESTRICTIVE` `aal2` TOTP verification whenever MFA is enrolled.
- `wallet_security_audit_logs` is **append-only** (SELECT only for merchant owner; zero UPDATE or DELETE RLS policies).
- `merchant_payout_destinations` (`sql/015`) saves merchant-owned Exchange deposit addresses for direct native `transfer()` sweeps with strict owner-only RLS.

### 3. Fail-Closed 2-of-2 Policy Co-Signer & Atomic Paymaster Lock (`src/api/_lib/`)
Before co-signing any withdrawal request, `api/_lib/wallet-policy.js` & `tx-builder.js` enforce:
- Live Supabase `getUser()` identity + `aal2` MFA session check (API keys are explicitly blocked from wallet mutations).
- Single-use WebAuthn Passkey assertion bound to the canonical RFC 8785 transaction payload hash, with monotonic `signCount` rollback detection.
- Per-transaction and rolling 24-hour USD caps (`$1,000/tx`, `$3,000/day` default) + destination allowlist enforcement.
- Deep transaction inspection (ERC-20 `0xa9059cbb` decoding, Solana SPL `TransferChecked`, TRON SHA-256 verification, and Bitcoin Native SegWit BIP-143 + Canonical Low-S DER).
- **Zero-Bridge Architecture:** Paykub executes pure native `transfer()` transactions only (no DEX routers, no cross-chain bridges).
- **Atomic Prepaid Paymaster Credit Lock (`sql/014`):** `reserve_gas_sponsorship_credit` locks both the withdrawal request (`status = 'executing'`) and merchant balance row with `FOR UPDATE` (never bypassed by `credit_exempt`), enforces a `$5.00` per-tx cap, and auto-refunds if Privy fails before broadcast.
- **Least Privilege RPCs:** Payment/credit RPCs revoke execute permissions from `PUBLIC`, `anon`, and `authenticated` roles, granting execute strictly to `service_role`.
- Paykub's P-256 authorization key can **only co-sign** inside a Privy 2-of-2 Key Quorum — without the merchant's Privy/Passkey approval, Paykub cannot execute any transfer.

### 4. Asymmetric Time-Locks & Escape Hatch
- **Tightening** limits applies immediately.
- **Relaxing** limits, raising daily caps, or disabling protections triggers a **24-hour Time-Lock** + instant Telegram security alert with one-click cancellation.
- **Key Export** has a **24-hour Cooldown** and **Emergency Recovery** has a **48-hour Time-Lock** so stolen Gmail/email credentials cannot drain funds before the merchant is alerted.

---

## Sync Auditable Files

Run from the `Poskub_pay` directory:
```bash
node public-security-repo/sync-auditable-files.mjs
```
