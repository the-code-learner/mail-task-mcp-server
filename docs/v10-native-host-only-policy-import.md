# Postmaster OSS v10: safe local administrator import for recipient rules

Previous per-project/account encrypted recipient policy was usable by
trusted Python Core code only. This proposal adds a concrete
command-line entrypoint available solely to the machine operator
who owns the original v10 Core PRIVATE 0700 directory as a nonroot UID.

Use the same full trusted --fresh or --upgrade origin/backup/rollback
arguments as the native v10 Core, plus:

    --operator-mail-metadata --host-import-recipient-policy
    --private-policy-file /ABSOLUTE/PRIVATE/rules.json
    --expected-policy-generation 0 --operator-confirmed

JSON contains EXACTLY account_id, allow_emails, allow_domains and
deny_emails arrays. The input file and parent directory MUST have
the current private Core UID owner and mode 0600/0700; all path
components must be free of symlinks. Duplicate JSON fields,
extra fields, wildcard/unsafe domains, truncated/oversized files,
stale generation and missing actual local operator confirmation
fail closed BEFORE adding an authorized policy revision.

The plaintext rule input must remain OUTSIDE the Core security
folder, original v9 backup, and staged v10 data. That matters
because the full private Core backup intentionally captures every
private file and the operator JSON source must NOT accidentally
be copied to it as plaintext. Only Fernet ciphertext/HMAC and a
strict monotonic generation enter Core SQLite; the CLI stdout
contains only account ID and aggregate counts, NEVER addresses.

This LOCAL host command is distinct from SDK stdio and CANNOT
be called as an MCP or WIT tool. There is NO external WebGUI
or authenticated remote session and NO mail send. Future owner
UI needs verified per-request Access JWT and matching approval
before it can bridge the same Core-owned policy update method.

Real original v9 account/complete pinned two-volume snapshot and
v9 rollback tests exercise actual subprocess CLI import, redacted
receipts, denial of insecure input, symlinks, extra/duplicate
fields, stale version, nonconfirmed operator, wrong source path
and full native private Core encrypted backup with no plaintext
operator rule source.

Development only. Original v9 installation and Portainer unchanged.