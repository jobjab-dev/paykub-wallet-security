-- ============================================================================
-- 012_supabase_auth_aal2.sql
-- Enforce AAL2 (TOTP MFA) at PostgreSQL RLS layer whenever MFA is enrolled
-- ============================================================================

CREATE OR REPLACE FUNCTION public.auth_satisfies_aal2()
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT
    (auth.jwt() ->> 'aal') = 'aal2'
    OR NOT EXISTS (
      SELECT 1
      FROM auth.mfa_factors f
      WHERE f.user_id = auth.uid()
        AND f.status = 'verified'
    );
$$;

REVOKE ALL ON FUNCTION public.auth_satisfies_aal2() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.auth_satisfies_aal2() TO authenticated;

DO $$
DECLARE
  tbl TEXT;
  tables TEXT[] := ARRAY[
    'merchants',
    'api_keys',
    'invoices',
    'webhook_logs',
    'credit_ledger',
    'merchant_custom_tokens'
  ];
BEGIN
  FOREACH tbl IN ARRAY tables LOOP
    EXECUTE format('DROP POLICY IF EXISTS "Enforce AAL2 if MFA enrolled" ON public.%I;', tbl);
    EXECUTE format($pol$
      CREATE POLICY "Enforce AAL2 if MFA enrolled"
      ON public.%I
      AS RESTRICTIVE
      FOR ALL
      TO authenticated
      USING ((SELECT public.auth_satisfies_aal2()))
      WITH CHECK ((SELECT public.auth_satisfies_aal2()));
    $pol$, tbl);
  END LOOP;
END $$;
