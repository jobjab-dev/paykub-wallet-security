-- 015_exchange_deposit_book.sql
-- Phase 2C: Merchant Exchange Deposit Book (Non-Custodial Saved Destinations for Per-Chain Transfer)
-- Zero Bridge / Zero DEX exposure: stores verified destination addresses only (OKX, Binance, Bitkub, etc.)

BEGIN;

CREATE TABLE IF NOT EXISTS public.merchant_payout_destinations (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  merchant_id UUID NOT NULL REFERENCES public.merchants(id) ON DELETE CASCADE,
  label TEXT NOT NULL DEFAULT 'My Exchange',
  exchange_name TEXT NOT NULL DEFAULT 'OKX',
  wallet_key TEXT NOT NULL,
  address TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (merchant_id, wallet_key, address)
);

CREATE INDEX IF NOT EXISTS idx_merchant_payout_destinations_lookup
  ON public.merchant_payout_destinations (merchant_id, wallet_key, created_at DESC);

ALTER TABLE public.merchant_payout_destinations ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Owner manage payout destinations" ON public.merchant_payout_destinations;
CREATE POLICY "Owner manage payout destinations"
  ON public.merchant_payout_destinations
  FOR ALL
  USING (
    EXISTS (
      SELECT 1 FROM public.merchants m
      WHERE m.id = merchant_payout_destinations.merchant_id
        AND m.owner_user_id = auth.uid()
    )
  )
  WITH CHECK (
    EXISTS (
      SELECT 1 FROM public.merchants m
      WHERE m.id = merchant_payout_destinations.merchant_id
        AND m.owner_user_id = auth.uid()
    )
  );

COMMIT;
