# Postmaster OSS v10: original IMAP header-only bridge

First genuinely functional native IMAP read-boundary, separate from
the v9 MailBridge/MailAccountStore constructors. The source of
credentials is the independently preflight-verified and restored
ORIGINAL v9 mail_accounts.db and mail_accounts.key from a new
frozen staged private data volume. The 44-byte original Fernet key
(optionally followed by one legacy LF byte) must have original UID,
single-link private mode, no symlinks. No key is created or rotated.
Only the verified original IMAP password is decrypted locally in
memory; the original SMTP password is NEVER accessed.

Native Core accepts trusted-launcher-only
`--operator-mail-metadata --operator-imap-exact-host HOST`, matching
the exact enabled old account host. Without BOTH options there is
NO IMAP tool and NO network connection. Plain IMAP, STARTTLS,
unapproved mailboxes, arbitrary hosts, implicit historical mail
permissions and all client-selected IMAP commands are rejected.

Where the operator has explicitly authorized network access,
the native client resolves DNS once, refuses ALL non-public resolved
addresses (including mixed public/private answers), pins the TCP
connection to the validated IP, verifies the original DNS hostname
through SNI and TLS certificate verification, and requires TLS1.2+.
Private/internal self-hosted IMAP endpoints need a separate
operator-reviewed private-network adapter; no insecure fallback.

The only new local MCP tool, `postmaster_imap_recent_headers`,
selects the original configured inbox using IMAP EXAMINE
(readonly=True) and fetches at most 20 messages with
BODY.PEEK[HEADER.FIELDS (FROM DATE SUBJECT MESSAGE-ID)]. No
BODY[], attachments, links, images, HTML or sender scripts are
retrieved. The native Core performs no STORE/COPY/EXPUNGE,
nor do these calls mark messages as seen. Output strips embedded
HTTP(S) URLs from header text and bounds headers to 32KiB each.
SMTP and original scheduled sends remain disabled/quarantined.

Real original v9 Fernet credentials, independently SHA-pinned
original two-volume snapshot and offline v9 rollback exercise
the complete Core with an injected fake IMAP protocol: verify
the exact old password, strict read-only SELECT, BODY.PEEK only,
bounded response, URL redaction, invalid host/key, no plaintext
or STARTTLS fallback and refusal of private DNS/IP rebinding.
The fake never reaches a real network. No-network OCI confirms
the tool is absent by default and opt-in tool listing only;
no fixture connects to a real email provider.

**Development only**: The remote IMAP network path has NOT been
tested against an external provider or hostile server. Do not
turn it on in production before strict egress firewall policies,
host-network/secret isolation, per-request Access JWT roles,
IMAP mailbox UIDVALIDITY/cursor support and full kernel proof #136.
Original live v9 account/keys remain untouched.