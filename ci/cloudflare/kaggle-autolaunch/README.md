# Postmaster v10 — dedicated Cloudflare Kaggle launcher

This production Cloudflare account's **separate and opt-in** development-only
Worker is intended to run Kaggle CPU and T4 test notebooks without GitHub
Actions. It does NOT run on or administer the existing Postmaster v9 deployment.

Worker script: \`postmaster-v10-kaggle-autolaunch\`.
Dedicated D1 binding: \`RUN_DB\`, database \`postmaster-v10-kaggle-launches\`.
Cloudflare Cron: hourly at minute zero, UTC; D1 limits each profile to one
attempt per 24-hour window and caps GPU reservations at 30 hours total.

After creation, add two **encrypted Worker secrets** in the Cloudflare dashboard:
\`KAGGLE_API_TOKEN\` (bearer API token of the owning Kaggle account) and
\`KAGGLE_USERNAME\` (the username associated with the token). Do NOT paste them
into the conversation, GitHub or environment defaults.

Once both secrets are present, an hourly Cron automatically starts a durable
120-hour window and attempts to launch a private Kaggle CPU notebook and
NVIDIA T4 notebook. The scheduled job repeats at most once per 24 hours within
that same window. T4 is bounded at 6 hours/session with a 5-hour differential
GPU fuzz soak; five daily reservations max out at 30 hours.
No accidental consumption occurs before credentials are configured.

Optional **unused** encrypted secrets: \`MODAL_TOKEN_ID\` and
\`MODAL_TOKEN_SECRET\`. The current Worker does not inspect or transmit either
and makes NO requests to Modal.

Security: no public launch API (all HTTP requests yield 404), no tokens in
notebook source, SHA-pinned public GitHub source, dedicated transactional D1
budget ledger, automatic expiration and no auto-retry of uncertain Kaggle
submission outcomes. No GitHub Actions runs are started by this Worker.

The first live authorized Kaggle submission is still unverified until the
account's secrets are entered and the next Cron fires. Review Kaggle results
and permissions separately; no hostile plugin runtime is being deployed.
