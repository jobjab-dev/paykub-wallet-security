import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const destRoot = path.join(__dirname, 'src');

const AUDITABLE_FILES = [
  { from: 'api/_lib/privy.js', to: 'api/_lib/privy.js' },
  { from: 'api/_lib/tx-builder.js', to: 'api/_lib/tx-builder.js' },
  { from: 'api/_lib/wallet-policy.js', to: 'api/_lib/wallet-policy.js' },
  { from: 'api/_lib/webauthn.js', to: 'api/_lib/webauthn.js' },
  { from: 'src/lib/passkey.ts', to: 'lib/passkey.ts' },
  { from: 'sql/012_supabase_auth_aal2.sql', to: 'sql/012_supabase_auth_aal2.sql' },
  { from: 'sql/013_embedded_wallet_security.sql', to: 'sql/013_embedded_wallet_security.sql' },
  { from: 'sql/014_gas_sponsorship_credit_and_wallet_toggle.sql', to: 'sql/014_gas_sponsorship_credit_and_wallet_toggle.sql' },
  { from: 'sql/015_exchange_deposit_book.sql', to: 'sql/015_exchange_deposit_book.sql' },
];

for (const item of AUDITABLE_FILES) {
  const srcPath = path.join(rootDir, item.from);
  const dstPath = path.join(destRoot, item.to);
  if (!fs.existsSync(srcPath)) {
    throw new Error(`Missing auditable source file: ${item.from}`);
  }
  fs.mkdirSync(path.dirname(dstPath), { recursive: true });
  fs.copyFileSync(srcPath, dstPath);
  console.log(`[synced] ${item.from} -> public-security-repo/src/${item.to}`);
}

console.log(`Synced ${AUDITABLE_FILES.length} auditable files cleanly.`);
