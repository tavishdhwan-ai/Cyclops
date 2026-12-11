import React from 'react';
import Link from 'next/link';
import { ShieldCheck, Lock, Database, Trash2, Server, ArrowLeft } from 'lucide-react';

export const metadata = {
  title: 'Privacy Policy | Cyclops',
  description:
    'Cyclops privacy policy, Google API Services User Data Policy Limited Use disclosure, metadata-only Gmail access, encryption, retention, and deletion controls.',
};

export default function PrivacyPolicyPage() {
  return (
    <main className="min-h-screen bg-background text-foreground py-10 px-4 sm:px-6 lg:px-8">
      <div className="max-w-3xl mx-auto space-y-8">
        <div className="flex items-center justify-between gap-4 border-b border-border pb-5">
          <div>
            <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
              Cyclops Security &amp; Trust Intelligence
            </p>
            <h1 className="text-2xl sm:text-3xl font-bold tracking-tight mt-1">Privacy Policy</h1>
            <p className="text-xs text-muted-foreground mt-1">
              Last updated: December 2026
            </p>
          </div>
          <Link
            href="/login"
            className="inline-flex items-center gap-1.5 text-xs font-medium px-3 py-2 rounded-lg border border-border hover:bg-muted transition-colors"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            <span>Back to Sign In</span>
          </Link>
        </div>

        {/* Affirmative Google Limited Use Compliance Statement */}
        <section className="rounded-xl border border-emerald-500/30 bg-emerald-500/5 p-5 space-y-2">
          <div className="flex items-center gap-2 text-sm font-bold text-emerald-700 dark:text-emerald-400">
            <ShieldCheck className="h-4 w-4 shrink-0" />
            <span>Google API Services User Data Policy — Limited Use Disclosure</span>
          </div>
          <p className="text-xs sm:text-sm leading-relaxed text-foreground">
            Cyclops&apos;s use and transfer to any other app of information received from Google APIs will adhere to the{' '}
            <a
              href="https://developers.google.com/terms/api-services-user-data-policy"
              target="_blank"
              rel="noopener noreferrer"
              className="underline font-medium"
            >
              Google API Services User Data Policy
            </a>
            , including the Limited Use requirements.
          </p>
        </section>

        {/* 1. Gmail OAuth Scope & Data Accessed */}
        <section className="space-y-3 text-sm leading-relaxed text-muted-foreground">
          <h2 className="text-base font-bold text-foreground flex items-center gap-2">
            <Lock className="h-4 w-4 text-foreground" />
            <span>1. Gmail Access Scope &amp; Metadata-Only Collection</span>
          </h2>
          <p>
            When you connect a Gmail account, Cyclops requests only the read-only metadata scope{' '}
            <code className="text-xs px-1.5 py-0.5 rounded bg-muted text-foreground">
              https://www.googleapis.com/auth/gmail.metadata
            </code>
            . Cyclops cannot send, delete, or modify emails or mailbox settings, and cannot request full message bodies
            or attachments through Gmail ingestion.
          </p>
          <ul className="list-disc pl-5 space-y-1.5 text-xs sm:text-sm">
            <li>
              <strong className="text-foreground">What Cyclops accesses:</strong> Your Gmail address, mailbox profile
              counts and history cursor, message and thread IDs, UTC message timestamps, system and custom labels
              (including Spam, Trash, and Sent), and allowlisted header fields (<code>From</code>, <code>To</code>,{' '}
              <code>Cc</code>, <code>Bcc</code>, <code>Reply-To</code>, <code>Date</code>,{' '}
              <code>Authentication-Results</code>, <code>Received-SPF</code>, <code>List-Id</code>, and{' '}
              <code>List-Unsubscribe</code>).
            </li>
            <li>
              <strong className="text-foreground">What Cyclops never retrieves or stores during Gmail ingestion:</strong>{' '}
              Subject lines, email bodies, snippets, file attachments, or embedded message content.
            </li>
            <li>
              <strong className="text-foreground">Explicit Two-Step Consent:</strong> Connecting Gmail requires explicit
              pre-OAuth privacy consent, and starting mailbox metadata ingestion requires a separate explicit metadata
              analysis consent. During the developer pilot, ingestion is capped at 100 messages unless you explicitly
              confirm full-mailbox analysis. Building a Personal Trust Graph requires an additional explicit graph
              construction consent.
            </li>
            <li>
              <strong className="text-foreground">Multi-Provider Support &amp; Corporate Isolation:</strong> When
              connecting non-Google providers (such as Microsoft Graph delegated <code>Mail.ReadBasic</code> or
              read-only TLS IMAP <code>EXAMINE</code>), Cyclops enforces the same metadata-only boundary, 30-day active
              retention target, and per-mailbox isolation. Corporate and educational accounts require explicit
              organisation authorisation and are never merged with personal communication graphs.
            </li>
            <li>
              <strong className="text-foreground">Personal Trust Graph Derived Intelligence:</strong> With your
              explicit graph consent, Cyclops transforms imported metadata into private entity nodes (account, email
              identities, domains, and verified organisations), relationships, and factual communication statistics
              (counts, timestamps, thread counts, and header-observed SPF/DKIM/DMARC tallies). Derived graph labels and
              provenance are encrypted with AES-256-GCM, keyed by tenant-specific HMAC identifiers, tied to the
              source records&apos; 30-day maximum expiration deadline, never shared across users, and immediately deleted
              when you withdraw consent, delete imported metadata, delete your graph, or disconnect Gmail.
            </li>
          </ul>
        </section>

        {/* 2. Purpose Boundaries */}
        <section className="space-y-3 text-sm leading-relaxed text-muted-foreground">
          <h2 className="text-base font-bold text-foreground">2. Strict Use &amp; Non-Transfer Boundaries</h2>
          <ul className="list-disc pl-5 space-y-1.5 text-xs sm:text-sm">
            <li>
              Gmail data is used solely to provide user-visible personal security and trust intelligence features within
              your Cyclops account.
            </li>
            <li>
              Cyclops never sells, rents, or transfers Gmail data to data brokers, advertising networks, or third-party
              analytics or AI providers.
            </li>
            <li>
              Cyclops never uses Gmail data for serving advertisements, determining creditworthiness, or training
              general-purpose AI or machine learning models.
            </li>
            <li>
              Human access to user Gmail data is prohibited except when strictly required for security incident
              investigation, legal compliance, or explicit user-requested support troubleshooting.
            </li>
          </ul>
        </section>

        {/* 3. Encryption, Key Management & Caching */}
        <section className="space-y-3 text-sm leading-relaxed text-muted-foreground">
          <h2 className="text-base font-bold text-foreground flex items-center gap-2">
            <Database className="h-4 w-4 text-foreground" />
            <span>3. Encryption, Key Management &amp; Token Caching</span>
          </h2>
          <ul className="list-disc pl-5 space-y-1.5 text-xs sm:text-sm">
            <li>
              <strong className="text-foreground">Application-Level AES-256-GCM Encryption:</strong> Stored Google OAuth
              refresh tokens and detailed header metadata payloads (<code>encrypted_metadata</code>, including sender,
              recipient, Reply-To, and label summaries) are encrypted at rest with AES-256-GCM using separate,
              server-side 256-bit keys (<code>GMAIL_TOKEN_ENCRYPTION_KEY</code> and{' '}
              <code>GMAIL_METADATA_ENCRYPTION_KEY</code>), independent from session signing and OAuth client secrets.
            </li>
            <li>
              <strong className="text-foreground">Structured Database Fields:</strong> Operational and triage columns
              (message and thread IDs, UTC timestamps, message direction, Spam/Trash/Unread flags, SPF/DKIM/DMARC
              header-observed status, recipient counts, expiration timestamps, and HMAC-SHA256 tenant-keyed sender and
              domain identifiers) are stored as structured PostgreSQL columns protected by TLS in transit, disk
              encryption, and PostgreSQL Row-Level Security / service-role isolation—they are not individually
              application-encrypted.
            </li>
            <li>
              <strong className="text-foreground">Short-Lived Access Token Caching:</strong> Google OAuth access tokens
              are cached only in backend process memory for at most their short token lifetime and are never persisted to
              disk, database tables, or browser storage.
            </li>
          </ul>
        </section>

        {/* 4. Infrastructure & Hosting Providers */}
        <section className="space-y-3 text-sm leading-relaxed text-muted-foreground">
          <h2 className="text-base font-bold text-foreground flex items-center gap-2">
            <Server className="h-4 w-4 text-foreground" />
            <span>4. Infrastructure &amp; Hosting Providers</span>
          </h2>
          <p className="text-xs sm:text-sm">
            Cyclops operates using the following infrastructure providers to deliver the service:
          </p>
          <ul className="list-disc pl-5 space-y-1.5 text-xs sm:text-sm">
            <li>
              <strong className="text-foreground">Vercel:</strong> Hosts the Next.js web application and authenticated
              same-origin API proxy routes.
            </li>
            <li>
              <strong className="text-foreground">Render:</strong> Hosts the FastAPI backend security, authentication,
              and Gmail metadata ingestion service.
            </li>
            <li>
              <strong className="text-foreground">Supabase PostgreSQL:</strong> Provides managed relational database
              storage for user profiles, encrypted credentials, ingestion checkpoints, and encrypted metadata payloads.
            </li>
          </ul>
        </section>

        {/* 5. Retention, Deletion & Consent Withdrawal */}
        <section className="space-y-3 text-sm leading-relaxed text-muted-foreground">
          <h2 className="text-base font-bold text-foreground flex items-center gap-2">
            <Trash2 className="h-4 w-4 text-foreground" />
            <span>5. Retention, Deletion &amp; Consent Withdrawal</span>
          </h2>
          <ul className="list-disc pl-5 space-y-1.5 text-xs sm:text-sm">
            <li>
              <strong className="text-foreground">30-Day Active Retention Target:</strong> Imported Gmail metadata and
              ingestion checkpoints carry a maximum 30-day expiration timestamp (<code>expires_at</code>) and are
              targeted for automated deletion by scheduled retention cleanup jobs after expiry, subject to standard
              database backup and snapshot lifecycle windows.
            </li>
            <li>
              <strong className="text-foreground">Withdraw Consent:</strong> In{' '}
              <em>Settings → Connected Accounts</em>, withdrawing metadata analysis consent immediately stops and fences
              any active ingestion workers and deletes your imported Gmail metadata and checkpoints while keeping your
              OAuth connection intact if desired.
            </li>
            <li>
              <strong className="text-foreground">Delete Imported Data:</strong> You can delete all imported Gmail
              metadata and checkpoints at any time via <em>Delete Imported Data</em> in{' '}
              <em>Settings → Connected Accounts</em>.
            </li>
            <li>
              <strong className="text-foreground">Disconnect Gmail &amp; Revoke Access:</strong> Using{' '}
              <em>Disconnect Gmail</em> attempts token revocation with Google and permanently deletes your stored OAuth
              credentials, consent records, jobs, checkpoints, and imported metadata from active Cyclops tables. You can
              also revoke Cyclops&apos;s access directly at{' '}
              <a
                href="https://myaccount.google.com/permissions"
                target="_blank"
                rel="noopener noreferrer"
                className="underline font-medium text-foreground"
              >
                myaccount.google.com/permissions
              </a>
              .
            </li>
          </ul>
        </section>

        <footer className="border-t border-border pt-5 flex flex-wrap items-center justify-between gap-3 text-xs text-muted-foreground">
          <span>Cyclops — Personal Trust &amp; Security Intelligence</span>
          <div className="flex items-center gap-4">
            <Link href="/login" className="underline hover:text-foreground">
              Sign In
            </Link>
            <Link href="/signup" className="underline hover:text-foreground">
              Create Account
            </Link>
            <Link href="/settings" className="underline hover:text-foreground">
              Connected Accounts
            </Link>
          </div>
        </footer>
      </div>
    </main>
  );
}
