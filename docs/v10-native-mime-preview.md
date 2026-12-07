# Postmaster v10 native MIME preview — no delivery or credential use

The local Core now exposes one additional operator-only encrypted
draft tool, `postmaster_mail_draft_preview_mime(draft_id)`.
Unlike the older v9 composer/send runtime, this is strictly an
RFC5322/MIME PREVIEW built using Python's standard email library.
No IMAP, SMTP, HTTP or other network operation can occur.

The `From:` identity is read from the FULLY SOURCE-ADMITTED original
mail account table in the separate v10 staged data copy; MCP callers
cannot supply a custom From address or access another actor/project's
draft. Recipient lists and body were already validated and Fernet
encrypted inside the new Core-private database.

Preview output includes Subject/To/Cc, a deterministic multipart
alternative boundary for original UTF-8 text+HTML, SHA-256 digest
and byte length, the first 4096 bytes of MIME as LITERAL text and
the number of Bcc recipients. A `Bcc:` MIME header and original
Bcc address are NEVER included in preview. Message-ID, Date and
Return-Path are deliberately NOT generated: preview is neither a
transmission-ready message nor SMTP authorization.

Any future WebGUI must show the `mime_text_excerpt` as escaped
text, never render the original HTML untrusted inside a privileged
iframe. It is not a WYSIWYG compose or sending tool; a separate
browser sandbox/Content-Security-Policy and MIME sanitizer will be
required before UI rendering.

Real original v9 account fixtures and a complete v3 SHA-pinned
original backup test deterministic MIME boundaries/sha, original
sender, hidden Bcc, text-only/HTML-only, Unicode subjects, long
body bounded output, revision-driven digest changes, foreign-owner
denial and rejection after discard. The official MCP SDK and
single no-publish OCI workflow now also call the real preview tool.

Every output remains explicitly marked smtp_send_possible=false.
Native SMTP send, recipient suppression revalidation, historical
handoff acknowledgment, remote Access JWT role binding and
real Portainer/kernel #136 prerequisites remain future work.