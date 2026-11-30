# Security Policy & Responsible Disclosure

## Reporting a Vulnerability

If you discover a security vulnerability in Paykub's Embedded Wallet, WebAuthn verification, transaction parser, spending policy engine, or Row Level Security policies:

- **Email:** `security@paykub.org` (PGP / encrypted reports welcome)
- **Private Advisory:** Open a private GitHub Security Advisory on the `paykub-wallet-security` repository.
- **Do NOT** exploit vulnerabilities against real merchant funds, brute-force production endpoints, or disrupt availability.

---

## In-Scope Components

1. `src/api/_lib/privy.js` — RFC 8785 request signing, deterministic UTXO derivation, Privy TEE provisioning & signing bridges.
2. `src/api/_lib/tx-builder.js` — Zero-Bridge native `transfer()` builders for EVM/Solana/TRON/Bitcoin BIP-143 SegWit Low-S DER.
3. `src/api/_lib/wallet-policy.js` — Per-tx/daily USD limits, asymmetric time-lock classification, ERC-20 & Tier-1 raw-hash transaction inspection.
4. `src/api/_lib/webauthn.js` — WebAuthn `rpIdHash`, origin allowlist, challenge binding, and `signCount` verification.
5. `src/lib/passkey.ts` — Browser WebAuthn registration and assertion flow.
6. `src/sql/012_supabase_auth_aal2.sql`, `src/sql/013_embedded_wallet_security.sql`, `src/sql/014_gas_sponsorship_credit_and_wallet_toggle.sql`, and `src/sql/015_exchange_deposit_book.sql` — Supabase RLS, `aal2` enforcement, atomic prepaid Paymaster credit lock/refund, least-privilege RPC `REVOKE`, and Exchange Deposit Book RLS.

## Response Targets & Safe Harbor

- Acknowledgement within **24 hours**
- Triage & severity confirmation within **72 hours**
- Good-faith research following responsible disclosure receives Safe Harbor against legal action.

---

## Out of Scope

- Social engineering, phishing against Paykub employees, or physical theft
- Third-party bugs belonging solely to Privy Enclave infrastructure or upstream blockchain nodes (though reproducible integration impact on Paykub is in scope)
- Missing best-practice headers without demonstrable exploit impact
