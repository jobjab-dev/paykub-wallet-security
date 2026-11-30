-- ============================================================================
-- Paykub Migration 013: Non-Custodial Merchant Embedded Wallet,
-- Spending Policies, WebAuthn Passkeys, Time-Locked Requests & Audit Logs
--
-- SECURITY INVARIANT:
-- This schema NEVER stores private keys, mnemonics, or encrypted seeds.
-- It stores ONLY public wallet metadata (privy_wallet_id, public address,
-- compressed public_key) and server-side spending policy / security state.
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ----------------------------------------------------------------------------
-- 1. Merchant Embedded Wallet Metadata (Public Identifiers Only)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.merchant_embedded_wallets (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  merchant_id UUID NOT NULL UNIQUE REFERENCES public.merchants(id) ON DELETE CASCADE,
  privy_user_id TEXT NOT NULL DEFAULT '',
  privy_key_quorum_id TEXT NOT NULL DEFAULT '',
  wallet_mode TEXT NOT NULL DEFAULT 'dual'
    CHECK (wallet_mode IN ('embedded', 'external', 'dual')),
  quorum_mode TEXT NOT NULL DEFAULT 'policy_cosigner_2of2'
    CHECK (quorum_mode IN ('policy_cosigner_2of2', 'privy_enclave_only')),
  chain_wallets JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_merchant_embedded_wallets_privy_user
  ON public.merchant_embedded_wallets (privy_user_id);

DROP TRIGGER IF EXISTS trg_merchant_embedded_wallets_updated_at ON public.merchant_embedded_wallets;
CREATE TRIGGER trg_merchant_embedded_wallets_updated_at
  BEFORE UPDATE ON public.merchant_embedded_wallets
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

-- ----------------------------------------------------------------------------
-- 2. Merchant Wallet Security & Spending Policy
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.merchant_wallet_policies (
  merchant_id UUID PRIMARY KEY REFERENCES public.merchants(id) ON DELETE CASCADE,
  require_2fa_withdrawal BOOLEAN NOT NULL DEFAULT true,
  require_passkey_withdrawal BOOLEAN NOT NULL DEFAULT true,
  per_tx_limit_usd NUMERIC(14, 2) NOT NULL DEFAULT 1000.00
    CHECK (per_tx_limit_usd >= 0),
  daily_limit_usd NUMERIC(14, 2) NOT NULL DEFAULT 3000.00
    CHECK (daily_limit_usd >= 0),
  allowlist_only BOOLEAN NOT NULL DEFAULT false,
  allowlist_addresses JSONB NOT NULL DEFAULT '[]'::jsonb,
  pending_policy_change JSONB DEFAULT NULL,
  export_cooldown_hours INTEGER NOT NULL DEFAULT 24
    CHECK (export_cooldown_hours >= 1 AND export_cooldown_hours <= 168),
  recovery_timelock_hours INTEGER NOT NULL DEFAULT 48
    CHECK (recovery_timelock_hours >= 24 AND recovery_timelock_hours <= 336),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

DROP TRIGGER IF EXISTS trg_merchant_wallet_policies_updated_at ON public.merchant_wallet_policies;
CREATE TRIGGER trg_merchant_wallet_policies_updated_at
  BEFORE UPDATE ON public.merchant_wallet_policies
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

-- ----------------------------------------------------------------------------
-- 3. WebAuthn Passkeys (Phishing-Resistant L3 Hardware / Synced Signers)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.merchant_passkeys (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  merchant_id UUID NOT NULL REFERENCES public.merchants(id) ON DELETE CASCADE,
  owner_user_id UUID NOT NULL,
  credential_id TEXT NOT NULL UNIQUE,
  public_key_spki TEXT NOT NULL,
  algorithm INTEGER NOT NULL DEFAULT -7,
  sign_count BIGINT NOT NULL DEFAULT 0 CHECK (sign_count >= 0),
  friendly_name TEXT NOT NULL DEFAULT 'Passkey',
  transports JSONB NOT NULL DEFAULT '[]'::jsonb,
  last_used_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_merchant_passkeys_merchant
  ON public.merchant_passkeys (merchant_id, owner_user_id, created_at DESC);

-- ----------------------------------------------------------------------------
-- 4. Wallet Action Requests (Withdrawals, Export Cooldown, Recovery, Policy Raise)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.merchant_wallet_requests (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  merchant_id UUID NOT NULL REFERENCES public.merchants(id) ON DELETE CASCADE,
  request_type TEXT NOT NULL
    CHECK (request_type IN ('withdrawal', 'export_unlock', 'recovery', 'policy_raise')),
  status TEXT NOT NULL DEFAULT 'pending_approval'
    CHECK (status IN ('pending_approval', 'timelocked', 'ready', 'executed', 'rejected', 'cancelled', 'expired')),
  chain_slug TEXT NOT NULL DEFAULT '',
  family TEXT NOT NULL DEFAULT '',
  token_symbol TEXT NOT NULL DEFAULT '',
  recipient_address TEXT NOT NULL DEFAULT '',
  amount_decimal TEXT NOT NULL DEFAULT '0',
  amount_usd NUMERIC(14, 2) NOT NULL DEFAULT 0,
  tx_payload_hash TEXT NOT NULL DEFAULT '',
  tx_hash TEXT NOT NULL DEFAULT '',
  policy_decision JSONB NOT NULL DEFAULT '{}'::jsonb,
  unlocks_at TIMESTAMPTZ,
  expires_at TIMESTAMPTZ,
  executed_at TIMESTAMPTZ,
  cancelled_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_merchant_wallet_requests_daily
  ON public.merchant_wallet_requests (merchant_id, request_type, status, created_at DESC);

-- ----------------------------------------------------------------------------
-- 5. Single-Use WebAuthn Challenges
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.webauthn_challenges (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  merchant_id UUID NOT NULL REFERENCES public.merchants(id) ON DELETE CASCADE,
  owner_user_id UUID NOT NULL,
  challenge TEXT NOT NULL UNIQUE,
  purpose TEXT NOT NULL
    CHECK (purpose IN ('register_passkey', 'withdrawal', 'export_unlock', 'recovery', 'policy_change')),
  context_hash TEXT NOT NULL DEFAULT '',
  used_at TIMESTAMPTZ,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_expiry
  ON public.webauthn_challenges (merchant_id, purpose, expires_at DESC);

-- ----------------------------------------------------------------------------
-- 6. Append-Only Security Audit Logs (NO UPDATE / DELETE RLS policies)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.wallet_security_audit_logs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  merchant_id UUID NOT NULL REFERENCES public.merchants(id) ON DELETE CASCADE,
  actor_user_id UUID,
  event_type TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'info'
    CHECK (severity IN ('info', 'warning', 'critical')),
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  ip_hmac TEXT NOT NULL DEFAULT 'redacted',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_wallet_security_audit_logs_merchant
  ON public.wallet_security_audit_logs (merchant_id, created_at DESC);

-- ============================================================================
-- Row Level Security (RLS) + Owner Scoping + Restrictive AAL2 Enforcement
-- ============================================================================
ALTER TABLE public.merchant_embedded_wallets ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.merchant_wallet_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.merchant_passkeys ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.merchant_wallet_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.webauthn_challenges ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.wallet_security_audit_logs ENABLE ROW LEVEL SECURITY;

-- Owner policies for mutable security tables
DO $$
DECLARE
  tbl TEXT;
  owner_tables TEXT[] := ARRAY[
    'merchant_embedded_wallets',
    'merchant_wallet_policies',
    'merchant_passkeys',
    'merchant_wallet_requests',
    'webauthn_challenges'
  ];
BEGIN
  FOREACH tbl IN ARRAY owner_tables LOOP
    EXECUTE format('DROP POLICY IF EXISTS "Merchant owner full access" ON public.%I;', tbl);
    EXECUTE format($pol$
      CREATE POLICY "Merchant owner full access"
      ON public.%I
      FOR ALL
      TO authenticated
      USING (
        EXISTS (
          SELECT 1 FROM public.merchants m
          WHERE m.id = merchant_id AND m.owner_user_id = auth.uid()
        )
      )
      WITH CHECK (
        EXISTS (
          SELECT 1 FROM public.merchants m
          WHERE m.id = merchant_id AND m.owner_user_id = auth.uid()
        )
      );
    $pol$, tbl);
  END LOOP;
END $$;

-- Append-only read policy for audit logs (authenticated users may SELECT only;
-- only backend service_role inserts logs, and nobody may UPDATE or DELETE via RLS)
DROP POLICY IF EXISTS "Merchant owner read audit logs" ON public.wallet_security_audit_logs;
CREATE POLICY "Merchant owner read audit logs"
  ON public.wallet_security_audit_logs
  FOR SELECT
  TO authenticated
  USING (
    EXISTS (
      SELECT 1 FROM public.merchants m
      WHERE m.id = merchant_id AND m.owner_user_id = auth.uid()
    )
  );

-- Restrictive AAL2 policy on all 6 tables whenever user has verified TOTP MFA
DO $$
DECLARE
  tbl TEXT;
  all_tables TEXT[] := ARRAY[
    'merchant_embedded_wallets',
    'merchant_wallet_policies',
    'merchant_passkeys',
    'merchant_wallet_requests',
    'webauthn_challenges',
    'wallet_security_audit_logs'
  ];
BEGIN
  FOREACH tbl IN ARRAY all_tables LOOP
    EXECUTE format('DROP POLICY IF EXISTS "Enforce AAL2 if MFA enrolled" ON public.%I;', tbl);
    EXECUTE format($pol$
      CREATE POLICY "Enforce AAL2 if MFA enrolled"
      ON public.%I
      AS RESTRICTIVE
      FOR ALL
      TO authenticated
      USING (
        (auth.jwt() ->> 'aal') = 'aal2'
        OR NOT EXISTS (
          SELECT 1 FROM auth.mfa_factors f
          WHERE f.user_id = auth.uid() AND f.status = 'verified'
        )
      )
      WITH CHECK (
        (auth.jwt() ->> 'aal') = 'aal2'
        OR NOT EXISTS (
          SELECT 1 FROM auth.mfa_factors f
          WHERE f.user_id = auth.uid() AND f.status = 'verified'
        )
      );
    $pol$, tbl);
  END LOOP;
END $$;
