import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';

console.log('--- Running Cyclops Gmail OAuth Integration Frontend Checks ---');

const root = process.cwd();

function readRepoFile(relPath: string): string {
  return fs.readFileSync(path.join(root, relPath), 'utf8');
}

// Test 1: Verify exact callback route and open-redirect / session protections
console.log('Test 1: Verify Gmail callback Next.js route security');
const callbackRoute = readRepoFile('src/app/api/integrations/gmail/callback/route.ts');
assert(
  callbackRoute.includes("request.cookies.get('sentinel_session')"),
  'Callback route must require sentinel_session HttpOnly cookie'
);
assert(
  callbackRoute.includes("new URL('/settings', requestUrl.origin)"),
  'Callback route must redirect strictly to internal /settings path (no arbitrary redirect destinations)'
);
assert(
  callbackRoute.includes('ALLOWED_STATUS_CODES'),
  'Callback route must sanitize redirect query parameters via strict allowlist'
);
console.log('✓ Callback route security checks passed');

// Test 2: Verify Next.js proxy enforces CSRF, allowlist, and bearer forwarding
console.log('Test 2: Verify Gmail proxy route CSRF and allowlist controls');
const proxyRoute = readRepoFile('src/app/api/integrations/gmail/[...path]/route.ts');
assert(
  proxyRoute.includes('verifySameOriginCsrf'),
  'Proxy route must enforce same-origin CSRF checks on state-changing requests'
);
assert(
  proxyRoute.includes('ALLOWED_SUBPATHS = new Set(') &&
    ['status', 'start', 'verify', 'reconnect', 'disconnect'].every((p) => proxyRoute.includes(p)),
  'Proxy route must restrict forwarded endpoints to the Gmail integration allowlist'
);
assert(
  proxyRoute.includes('x-cyclops-csrf'),
  'Proxy route must require custom anti-CSRF header'
);
assert(
  proxyRoute.includes('const authHeader = sessionCookie\n    ? `Bearer ${sessionCookie}`'),
  'Proxy route must prioritize authoritative HttpOnly sentinel_session cookie over client Authorization header'
);
console.log('✓ Proxy route CSRF, cookie precedence, and allowlist checks passed');

// Test 3: Verify Settings Connected Accounts UI, /privacy page & Limited Use disclosures
console.log('Test 3: Verify ConnectedAccountsSection UI, /privacy page, and privacy disclosures');
const sectionCode = readRepoFile('src/components/settings/ConnectedAccountsSection.tsx');
assert(sectionCode.includes('gmail.metadata'), 'UI must clearly disclose gmail.metadata least-privilege scope');
assert(!sectionCode.includes('https://www.googleapis.com/auth/gmail.readonly'), 'UI must not request legacy gmail.readonly scope');
assert(
  sectionCode.includes('cannot send, delete, or modify'),
  'UI must explain Cyclops cannot send, delete, or modify emails'
);
assert(sectionCode.includes('href="/privacy"'), 'ConnectedAccountsSection must link to /privacy');
assert(sectionCode.includes('Connect Gmail'), 'UI must include Connect Gmail action');
assert(sectionCode.includes('Verify Connection'), 'UI must include Verify Connection action');
assert(sectionCode.includes('Disconnect Gmail'), 'UI must include Disconnect Gmail action');
assert(sectionCode.includes('Reconnect Gmail'), 'UI must include Reconnect Gmail action');
assert(sectionCode.includes('myaccount.google.com/permissions'), 'UI must include manual revocation guidance');
assert(
  sectionCode.includes('res.status >= 500'),
  'UI must distinguish 5xx backend/database errors from 401 biometric session errors'
);

const privacyPage = readRepoFile('src/app/privacy/page.tsx');
assert(
  privacyPage.includes('Google API Services User Data Policy') && privacyPage.includes('Limited Use requirements'),
  '/privacy must include Google affirmative Limited Use compliance statement'
);
assert(privacyPage.includes('https://www.googleapis.com/auth/gmail.metadata'), '/privacy must disclose gmail.metadata scope');
assert(privacyPage.includes('Vercel') && privacyPage.includes('Render') && privacyPage.includes('Supabase PostgreSQL'), '/privacy must disclose hosting providers');
assert(privacyPage.includes('not individually') || privacyPage.includes('not individually application-encrypted'), '/privacy must accurately clarify structured columns vs encrypted_metadata');

const loginPage = readRepoFile('src/app/login/page.tsx');
assert(loginPage.includes('href="/privacy"'), 'Login & Signup form must link to /privacy');
console.log('✓ ConnectedAccountsSection UI & /privacy disclosure checks passed');

// Test 4: Verify Settings page integrates Connected Accounts tab cleanly
console.log('Test 4: Verify Settings page integrates Connected Accounts tab');
const settingsPage = readRepoFile('src/app/settings/page.tsx');
assert(
  settingsPage.includes("id: 'integrations', label: 'Connected Accounts'"),
  'Settings page must render Connected Accounts tab'
);
assert(settingsPage.includes('<ConnectedAccountsSection'), 'Settings page must render ConnectedAccountsSection');
assert(settingsPage.includes('<Suspense'), 'Settings page using useSearchParams must be wrapped in Suspense');
console.log('✓ Settings page integration verified');

// Test 5: Verify Mailbox Intelligence UI & Gmail ingestion proxy subpaths
console.log('Test 5: Verify MailboxIntelligencePanel UI & ingestion proxy allowlist');
const proxyCode2 = readRepoFile('src/app/api/integrations/gmail/[...path]/route.ts');
for (const sub of ['ingestion/status', 'ingestion/consent', 'ingestion/start', 'ingestion/step', 'ingestion/pause', 'ingestion/resume', 'ingestion/cancel', 'ingestion/data']) {
  assert(proxyCode2.includes(sub), `Proxy route must allowlist ${sub}`);
}
assert(sectionCode.includes('<MailboxIntelligencePanel'), 'ConnectedAccountsSection must integrate MailboxIntelligencePanel');
const mailboxPanel = readRepoFile('src/components/settings/MailboxIntelligencePanel.tsx');
assert(mailboxPanel.includes('Metadata-Only Analysis Disclosure'), 'Must display metadata-only disclosure');
assert(mailboxPanel.includes('Start Analysis'), 'Must provide Start Analysis control');
assert(mailboxPanel.includes('Delete Imported Data'), 'Must provide Delete Imported Data control');
assert(mailboxPanel.includes('Withdraw Consent'), 'Must support consent withdrawal');
console.log('✓ MailboxIntelligencePanel UI & ingestion proxy checks passed');

// Test 6: Verify Personal Trust Graph UI, Emails tab integration & proxy allowlist
console.log('Test 6: Verify PersonalTrustGraphPanel UI & trust-graph proxy allowlist');
for (const sub of ['trust-graph/status', 'trust-graph/consent', 'trust-graph/start', 'trust-graph/step', 'trust-graph/pause', 'trust-graph/resume', 'trust-graph/graph', 'trust-graph/data']) {
  assert(proxyCode2.includes(sub), `Proxy route must allowlist ${sub}`);
}
const emailsPage = readRepoFile('src/app/emails/page.tsx');
assert(emailsPage.includes('<PersonalTrustGraphPanel'), 'Emails page must integrate PersonalTrustGraphPanel');
const ptgPanel = readRepoFile('src/components/email-security/PersonalTrustGraphPanel.tsx');
assert(ptgPanel.includes('Build Personal Trust Graph'), 'Must provide Build Personal Trust Graph control');
assert(ptgPanel.includes('Delete Personal Trust Graph'), 'Must provide Delete Personal Trust Graph control');
assert(ptgPanel.includes('Personal Trust Graph Processing Disclosure'), 'Must display graph-specific consent disclosure');
console.log('✓ PersonalTrustGraphPanel UI & proxy checks passed');

// Test 7: Verify Universal Mailbox Connector UI & proxy routes
console.log('Test 7: Verify UniversalMailboxConnectCard UI & universal mailbox proxy');
const mbCard = readRepoFile('src/components/settings/UniversalMailboxConnectCard.tsx');
assert(mbCard.includes('Connect Email Account'), 'Must provide Connect Email Account workflow');
assert(mbCard.includes('/api/integrations/mailboxes/discover'), 'Must call universal provider discovery');
assert(mbCard.includes('Use Manual TLS IMAP Fallback'), 'Must support manual TLS IMAP fallback');
assert(sectionCode.includes('<UniversalMailboxConnectCard'), 'ConnectedAccountsSection must integrate UniversalMailboxConnectCard');
const mbProxy = readRepoFile('src/app/api/integrations/mailboxes/[...path]/route.ts');
assert(mbProxy.includes('discover') && mbProxy.includes('connect'), 'Universal proxy must allowlist discover and connect');
console.log('✓ UniversalMailboxConnectCard UI & proxy checks passed');

console.log('--- All Gmail Integration Frontend Tests Passed Successfully! ---');
