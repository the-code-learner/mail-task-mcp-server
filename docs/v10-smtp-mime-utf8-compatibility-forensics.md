# Native OSS v10: SMTP ASCII vs UTF-8 compatibility, forensic finding

**Source:** explicit read-only Postmaster MCP access to current configured
mail accounts and existing returned messages (December 7, 2026).
No test emails sent; no original v9 installation/Portainer updated.
Standalone development-only SMTP MIME compatibility fix stacked on
the native v10 original-source sender-deny guard PR #269.

## Real original account EHLO capabilities

All four checked configured original sender accounts currently use
`smtp.hostinger.com:465` over implicit TLS. The existing read-only
`test_email_account(refresh=false)` returned:

- `smtp.ok=true`; authenticated TLS transport works.
- `smtp.capabilities["8bitmime"]=true`.
- `smtp.capabilities["smtputf8"]=false`.
- EHLO announced `8BITMIME`, `AUTH`, `BURL`, `CHUNKING`,
  `ENHANCEDSTATUSCODES`, `PIPELINING`, and `SIZE`; no
  `SMTPUTF8` or `DSN` extension.

These are capabilities observed on this date, not guaranteed invariants
for future server upgrades. All account IDs and credentials are
omitted from ordinary error/diagnostic output.

Read-only original incoming Mail Delivery System/MAILER-DAEMON reports
under `INBOX` include e.g. `551 5.1.1 recipient is not exist`,
`554 RCPT ... doesn't exist`, `550 Invalid Recipient`,
`550 5.1.1 account does not exist`, `450 4.7.1 Greylisted`,
and `550 Relay not permitted`. These DSN messages do NOT
establish an SMTPUTF8 failure; no literal `SMTPUTF8` string was found
in the bounded INBOX DSN search. Some other failures may be remote-MX
or transport problems. We must not label those returned messages as
Unicode/SMTPUTF8 failures.

**Crucial independent confirmation from the EXISTING Postmaster
delivery-attempt journal** (read-only `list_tracking_deliveries`, not
the return emails): **SEVEN permanently failed original delivery
attempts** record:

```text
last_error_classification = unsupported_smtp_capability
attempts[0].detail         = SMTPUTF8 is required but not advertised by the server
attempts[0].smtp_code      = null
attempts[0].phase          = auth
attempt_count              = 1
```

Four attempts from the original partnerships account were logged
on **2026-08-23**, two original personal-account attempts on
**2026-09-25**, and one further personal-account attempt on
**2026-11-12**. All recorded recipient mailboxes and the affected
sender identities have ASCII-only address syntax. This directly
proves an original **local sender-side capability check failure**
rather than a remote MX bounce or a requirement for Unicode mailbox
local parts. These were historical unsuccessful attempts and **were
not re-sent, marked delivered, or authorized** by this investigation.
The public repository deliberately includes no personal recipient
lists, message text, raw tracking tokens or mail passwords from the
real original ledger.

## Standards and timeline

- RFC 821 (August 1982) SMTP ASCII-era transmission;
  RFC 5321/5322 (2008) modern SMTP/message syntax.
- RFC 2045/2047 (1996) MIME content-transfer encoding and
  `=?utf-8?...?=` encoded-word headers, where Unicode Subject
  and display names are faithfully preserved but transported in ASCII.
  RFC 2231 covers non-ASCII attachment filename parameters.
- RFC 6152 (March 2011) `8BITMIME` permits 8-bit MIME bodies
  when independently announced; it is **NOT** `SMTPUTF8`.
- RFC 6531/6532 (February 2012) `SMTPUTF8` permits actual UTF-8
  mailbox identities/internationalized direct UTF-8 headers. It is
  OPTIONAL and many relays still do not advertise it.
- Python `smtplib.SMTP.send_message` can automatically use
  `SMTPUTF8` for true non-ASCII **envelope** mailboxes when available;
  plain Unicode message content alone does not require that extension.

Primary sources:

- https://www.rfc-editor.org/rfc/rfc821.html
- https://www.rfc-editor.org/rfc/rfc2045.html
- https://www.rfc-editor.org/rfc/rfc2047.html
- https://www.rfc-editor.org/rfc/rfc2231.html
- https://www.rfc-editor.org/rfc/rfc6152.html
- https://www.rfc-editor.org/rfc/rfc6531.html
- https://www.rfc-editor.org/rfc/rfc6532.html
- https://docs.python.org/3/library/smtplib.html

## Confirmed original code defect and safe staging-only correction

In original `src/postmaster/mail_v950.py`:

```python
for header in ("From", "To", "Cc", "Subject"):
    str(msg.get(header, "")).encode("ascii")
```

This checks decoded Unicode **header values**, not serialized MIME,
and incorrectly throws `SMTPUTF8 is required but not advertised by
the server` even for a normal ASCII sender/recipient with
`Subject: Caffè` or `From: Thérèse <sender@example.org>`.
The actual Hostinger EHLO does NOT support `SMTPUTF8`.

The same legacy source used
`smtp.data(msg.as_bytes(policy=policy.SMTP))`: Python can generate
a direct 8-bit UTF-8 MIME body by default. This is safe only when
the SMTP transaction correctly negotiates `BODY=8BITMIME`. The
original code did not request that extension for an ordinary 8-bit
body. Thus the original implementation had TWO independent bugs:

1. **False-positive SMTPUTF8 requirement** for ASCII-envelope
   Unicode Subject or display names, before `MAIL FROM`.
2. **Potential 8-bit MIME undeclared body transport** for text
   with non-ASCII bytes, despite `8BITMIME` being available.

The new pure `smtp_charset_compat.prepare_smtp_mime` plans
protocol options and serializes the payload *without network access*.
For ASCII envelope addresses it uses SMTP policy with
`cte_type="7bit"`; all headers are RFC2047/2231 encoded, MIME
parts are automatically quoted-printable or base64, the entire
wire payload is ASCII and **no `SMTPUTF8` or `BODY=8BITMIME`
is necessary**. Unicode content is preserved exactly when decoded.
It rejects Bcc in raw message headers and any unsafe envelope
control characters. No attempt is made to convert an actual
internationalized mailbox local part to ASCII: that would silently
rewrite a different account. When non-ASCII envelope addresses
actually require SMTPUTF8, the transport requires BOTH `SMTPUTF8`
and `8BITMIME`; otherwise it refuses before `MAIL FROM`.

The original v9.5 source implementation is patched IN THIS UNMERGED
STAGING BRANCH ONLY, with fake SMTP transactions verifying the exact
MAIL options and that transmitted MIME octets are 7-bit safe.
No real SMTP request or email is sent.

The native v10 Core `preview_mime` now uses the SAME pure MIME
compatibility logic; original account-address verification, Bcc
privacy, exact encrypted draft revision and no-send review checks
remain unchanged. Preview reports `mime_seven_bit_transport_compatible`
and `smtp_utf8_envelope_required` but NEVER enables an SMTP socket,
queued scheduler, human approval or outbound-mail tool.

**Release gates:** exact-HEAD full original v9→v10 migration/rollback,
actual no-network UID10001 Docker native MCP, original-private key
snapshot/restore and fake 8BITMIME-only/SMTPUTF8-absent
RFC2047/RFC2231 transport tests must all pass.

`mail_send_enabled=false`, `approved_to_send=false`,
`smtp_send_possible=false`, `live_cutover_authorized=false`
remain unchanged. Neither the old running version nor its persistent
email/tracking/stored-file/scheduler state is modified by this draft.
