-- 014_gas_sponsorship_credit_and_wallet_toggle.sql
-- OWASP-hardened atomic prepaid gas sponsorship reservation/refund + embedded wallet enable/disable toggles.
-- Safe to re-run (idempotent). Apply in Supabase SQL Editor.

BEGIN;

-- 1. Embedded wallet master ON/OFF + selected chain family keys
ALTER TABLE IF EXISTS public.merchant_embedded_wallets
  ADD COLUMN IF NOT EXISTS is_enabled BOOLEAN NOT NULL DEFAULT true,
  ADD COLUMN IF NOT EXISTS enabled_wallet_keys TEXT[] NOT NULL DEFAULT ARRAY[
    'evm','solana','tron','sui','aptos','stellar','xrp','bitcoin','ton','litecoin','dogecoin','bitcoincash','dash'
  ];

-- 2. Withdrawal request gas reservation & atomic execution locking fields
ALTER TABLE IF EXISTS public.merchant_wallet_requests
  ADD COLUMN IF NOT EXISTS sponsor_gas BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS gas_charge_usd NUMERIC(14,6) NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS gas_reserved BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS gas_refunded BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS gas_ledger_id UUID,
  ADD COLUMN IF NOT EXISTS executing_at TIMESTAMPTZ;

-- Ensure merchant_wallet_requests.status allows 'executing' for atomic replay lock
DO $$
DECLARE
  v_conname TEXT;
BEGIN
  SELECT conname INTO v_conname
  FROM pg_constraint
  WHERE conrelid = 'public.merchant_wallet_requests'::regclass
    AND contype = 'c'
    AND pg_get_constraintdef(oid) ILIKE '%status%'
    AND pg_get_constraintdef(oid) ILIKE '%pending%';

  IF v_conname IS NOT NULL THEN
    EXECUTE format('ALTER TABLE public.merchant_wallet_requests DROP CONSTRAINT %I', v_conname);
  END IF;
END $$;

ALTER TABLE public.merchant_wallet_requests
  DROP CONSTRAINT IF EXISTS merchant_wallet_requests_status_check;

ALTER TABLE public.merchant_wallet_requests
  ADD CONSTRAINT merchant_wallet_requests_status_check
  CHECK (status IN (
    'pending_approval',
    'timelocked',
    'ready',
    'executing',
    'executed',
    'rejected',
    'cancelled',
    'expired',
    'failed'
  ));

-- 3. Allow gas sponsorship ledger entries in public.credit_ledger
DO $$
DECLARE
  v_conname TEXT;
BEGIN
  SELECT conname INTO v_conname
  FROM pg_constraint
  WHERE conrelid = 'public.credit_ledger'::regclass
    AND contype = 'c'
    AND pg_get_constraintdef(oid) ILIKE '%entry_type%';

  IF v_conname IS NOT NULL THEN
    EXECUTE format('ALTER TABLE public.credit_ledger DROP CONSTRAINT %I', v_conname);
  END IF;
END $$;

ALTER TABLE public.credit_ledger
  DROP CONSTRAINT IF EXISTS credit_ledger_entry_type_check;

ALTER TABLE public.credit_ledger
  ADD CONSTRAINT credit_ledger_entry_type_check
  CHECK (entry_type IN (
    'starter_bonus',
    'topup',
    'spread_deduction',
    'admin_adjustment',
    'gas_sponsorship_deduction',
    'gas_sponsorship_refund'
  ));

-- 4. Atomic prepaid credit reservation RPC (ignores credit_exempt: real gas is always prepaid)
CREATE OR REPLACE FUNCTION public.reserve_gas_sponsorship_credit(
  p_request_id UUID,
  p_merchant_id UUID,
  p_mode TEXT,
  p_charge_usd NUMERIC,
  p_note TEXT DEFAULT 'Embedded wallet gas sponsorship reservation'
)
RETURNS TABLE (
  ok BOOLEAN,
  error_code TEXT,
  ledger_id UUID,
  balance_after_usd NUMERIC
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_mode TEXT := CASE WHEN p_mode = 'test' THEN 'test' ELSE 'live' END;
  v_req RECORD;
  v_merchant RECORD;
  v_current_balance NUMERIC(14,6);
  v_new_balance NUMERIC(14,6);
  v_ledger_id UUID;
BEGIN
  IF p_charge_usd IS NULL OR p_charge_usd <= 0 OR p_charge_usd > 5.000000 THEN
    RETURN QUERY SELECT false, 'invalid_gas_charge'::TEXT, NULL::UUID, 0::NUMERIC;
    RETURN;
  END IF;

  -- Lock withdrawal request row to prevent double reservation / replay races
  SELECT id, merchant_id, status, gas_reserved, gas_refunded
  INTO v_req
  FROM public.merchant_wallet_requests
  WHERE id = p_request_id
    AND merchant_id = p_merchant_id
  FOR UPDATE;

  IF NOT FOUND THEN
    RETURN QUERY SELECT false, 'request_not_found'::TEXT, NULL::UUID, 0::NUMERIC;
    RETURN;
  END IF;

  IF v_req.status <> 'executing' THEN
    RETURN QUERY SELECT false, 'request_not_locked_executing'::TEXT, NULL::UUID, 0::NUMERIC;
    RETURN;
  END IF;

  IF COALESCE(v_req.gas_reserved, false) = true THEN
    RETURN QUERY SELECT false, 'gas_already_reserved'::TEXT, NULL::UUID, 0::NUMERIC;
    RETURN;
  END IF;

  -- Lock merchant balance row; explicitly do NOT bypass via credit_exempt
  SELECT id, credit_balance_usd, test_credit_balance_usd
  INTO v_merchant
  FROM public.merchants
  WHERE id = p_merchant_id
  FOR UPDATE;

  IF NOT FOUND THEN
    RETURN QUERY SELECT false, 'merchant_not_found'::TEXT, NULL::UUID, 0::NUMERIC;
    RETURN;
  END IF;

  IF v_mode = 'test' THEN
    v_current_balance := COALESCE(v_merchant.test_credit_balance_usd, 0);
  ELSE
    v_current_balance := COALESCE(v_merchant.credit_balance_usd, 0);
  END IF;

  IF v_current_balance < p_charge_usd THEN
    RETURN QUERY SELECT false, 'insufficient_credit'::TEXT, NULL::UUID, v_current_balance;
    RETURN;
  END IF;

  v_new_balance := ROUND((v_current_balance - p_charge_usd)::NUMERIC, 6);

  IF v_mode = 'test' THEN
    UPDATE public.merchants
    SET test_credit_balance_usd = v_new_balance
    WHERE id = p_merchant_id;
  ELSE
    UPDATE public.merchants
    SET credit_balance_usd = v_new_balance
    WHERE id = p_merchant_id;
  END IF;

  INSERT INTO public.credit_ledger (
    merchant_id,
    entry_type,
    mode,
    amount_usd,
    balance_after_usd,
    note
  )
  VALUES (
    p_merchant_id,
    'gas_sponsorship_deduction',
    v_mode,
    -ROUND(p_charge_usd::NUMERIC, 6),
    v_new_balance,
    LEFT(COALESCE(p_note, 'Embedded wallet gas sponsorship'), 400)
  )
  RETURNING id INTO v_ledger_id;

  UPDATE public.merchant_wallet_requests
  SET sponsor_gas = true,
      gas_charge_usd = ROUND(p_charge_usd::NUMERIC, 6),
      gas_reserved = true,
      gas_refunded = false,
      gas_ledger_id = v_ledger_id
  WHERE id = p_request_id;

  RETURN QUERY SELECT true, NULL::TEXT, v_ledger_id, v_new_balance;
END;
$$;

-- 5. Atomic refund RPC if Privy call fails before returning a transaction hash
CREATE OR REPLACE FUNCTION public.refund_gas_sponsorship_credit(
  p_request_id UUID,
  p_merchant_id UUID,
  p_mode TEXT,
  p_note TEXT DEFAULT 'Refund failed gas sponsorship execution'
)
RETURNS TABLE (
  ok BOOLEAN,
  refunded BOOLEAN,
  amount_refunded_usd NUMERIC,
  balance_after_usd NUMERIC
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_mode TEXT := CASE WHEN p_mode = 'test' THEN 'test' ELSE 'live' END;
  v_req RECORD;
  v_merchant RECORD;
  v_current_balance NUMERIC(14,6);
  v_new_balance NUMERIC(14,6);
BEGIN
  SELECT id, merchant_id, gas_reserved, gas_refunded, gas_charge_usd
  INTO v_req
  FROM public.merchant_wallet_requests
  WHERE id = p_request_id
    AND merchant_id = p_merchant_id
  FOR UPDATE;

  IF NOT FOUND THEN
    RETURN QUERY SELECT false, false, 0::NUMERIC, 0::NUMERIC;
    RETURN;
  END IF;

  IF COALESCE(v_req.gas_reserved, false) = false
     OR COALESCE(v_req.gas_refunded, false) = true
     OR COALESCE(v_req.gas_charge_usd, 0) <= 0 THEN
    RETURN QUERY SELECT true, false, 0::NUMERIC, 0::NUMERIC;
    RETURN;
  END IF;

  SELECT id, credit_balance_usd, test_credit_balance_usd
  INTO v_merchant
  FROM public.merchants
  WHERE id = p_merchant_id
  FOR UPDATE;

  IF NOT FOUND THEN
    RETURN QUERY SELECT false, false, 0::NUMERIC, 0::NUMERIC;
    RETURN;
  END IF;

  IF v_mode = 'test' THEN
    v_current_balance := COALESCE(v_merchant.test_credit_balance_usd, 0);
    v_new_balance := ROUND((v_current_balance + v_req.gas_charge_usd)::NUMERIC, 6);
    UPDATE public.merchants
    SET test_credit_balance_usd = v_new_balance
    WHERE id = p_merchant_id;
  ELSE
    v_current_balance := COALESCE(v_merchant.credit_balance_usd, 0);
    v_new_balance := ROUND((v_current_balance + v_req.gas_charge_usd)::NUMERIC, 6);
    UPDATE public.merchants
    SET credit_balance_usd = v_new_balance
    WHERE id = p_merchant_id;
  END IF;

  INSERT INTO public.credit_ledger (
    merchant_id,
    entry_type,
    mode,
    amount_usd,
    balance_after_usd,
    note
  )
  VALUES (
    p_merchant_id,
    'gas_sponsorship_refund',
    v_mode,
    v_req.gas_charge_usd,
    v_new_balance,
    LEFT(COALESCE(p_note, 'Refund failed gas sponsorship execution'), 400)
  );

  UPDATE public.merchant_wallet_requests
  SET gas_refunded = true
  WHERE id = p_request_id;

  RETURN QUERY SELECT true, true, v_req.gas_charge_usd, v_new_balance;
END;
$$;

-- Least privilege: RPCs executable ONLY by backend service_role
REVOKE ALL ON FUNCTION public.reserve_gas_sponsorship_credit(UUID, UUID, TEXT, NUMERIC, TEXT) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.refund_gas_sponsorship_credit(UUID, UUID, TEXT, TEXT) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.reserve_gas_sponsorship_credit(UUID, UUID, TEXT, NUMERIC, TEXT) TO service_role;
GRANT EXECUTE ON FUNCTION public.refund_gas_sponsorship_credit(UUID, UUID, TEXT, TEXT) TO service_role;

COMMIT;
