# Private CORTEX source through a GitHub App (no GitHub Actions)

Status (2026-12-07): **LIVE in Worker version 29** (Cloudflare version `49a41e66-28ac-4447-9ed8-2109481364ce`). The GitHub App has been installed with repository-specific `Contents: read` access, all four Cloudflare bindings are present as encrypted secrets, and the compute project `cortex-24b` is pinned to private `the-code-learner/CORTEX` commit `6ea677794aeaeac01531e786020561b98b86426b`. Private-source canary job `cortex-private-app-cpu-20261207a` reached `SUBMITTED` with an authenticated Kaggle notebook receipt. This proves GitHub App/private source retrieval and Kaggle submission, **not yet completed notebook execution**. The original SQLite `KaggleAlarmClock` Durable Object, database bindings, legacy Postmaster queue, and disabled public worker HTTP routes were preserved.

## Why GitHub App, not PAT

- Repository-scoped read-only access. Install the App only on `the-code-learner/CORTEX` and grant Repository permissions > **Contents: Read-only** (Metadata: Read is implicit). No writes, org/user permissions, webhooks, or events.
- Workers create **installation tokens valid approximately one hour**, reduced further to only the repository `CORTEX` and `contents:read` in each token request. No stored long-lived user PAT.
- Github App requests use GitHub REST API from the Cloudflare Worker. **GitHub Actions are not invoked.**
- Even if read permission is granted to multiple repos by mistake, the Worker refuses all except its explicit `GITHUB_APP_ALLOWED_REPO` configuration. Keep GitHub installation scoped to CORTEX regardless.

## One-time GitHub account action (cannot be carried out by the existing ChatGPT GitHub connector)

1. Open https://github.com/settings/apps/new while signed into the owner account `the-code-learner`. Register a **private** GitHub App; suggested display name: `cortex24b-cloudflare-compute-reader` (if available). Homepage URL can be the GitHub CORTEX repository URL.
2. Turn off **Active** under Webhook (no callback necessary). Under Repository permissions set only `Contents: Read-only`. Leave other extra permissions unset, event subscriptions empty.
3. Create App, then click **Install App** and choose **Only select repositories → CORTEX**. Do not select All repositories.
4. Under the new App's General settings copy the numeric **App ID** (not Client ID), and generate a **private key (.pem)**. Find the numeric **installation ID** in the App installation settings URL. Never paste the private key in chat, a GitHub issue, Git commit, runner, notebook, D1 row or logs.

## Cloudflare secrets and configuration

Configure the EXISTING Worker `postmaster-v10-kaggle-autolaunch` directly in Cloudflare Workers & Pages → Settings → Variables and Secrets:

| Name | Type | Value |
| --- | --- | --- |
| `GITHUB_APP_ID` | text / secret | Numeric GitHub App ID |
| `GITHUB_APP_INSTALLATION_ID` | text / secret | Numeric installation ID for the owner account |
| `GITHUB_APP_PRIVATE_KEY` | **encrypted secret** | Complete generated `.pem` file, including BEGIN/END markers |
| `GITHUB_APP_ALLOWED_REPO` | text | `the-code-learner/CORTEX` |

Keep app secret scoped to the Worker. No credential is needed in Kaggle or GitHub Actions. Restrict Cloudflare account API access because the compute queue is managed through Cloudflare account-level authenticated D1 writes.

## Enabling CORTEX private pinned source

After the GitHub App is installed and the Worker release with `github-app-source.mjs` has been deployed and checked:

1. Approve an exact 40-character commit SHA in **private** `the-code-learner/CORTEX` and an entrypoint `.py` path at that commit.
2. Update the D1 `compute_projects` row for `cortex-24b` to `github_repo='the-code-learner/CORTEX'` and `approved_sha='<approved 40-hex commit>'`. Use parameter-bound SQL via Cloudflare MCP.
3. Queue a **CPU** canary job (`profile='cpu'`, `planned_gpu_seconds=0`) pointing to an entry script at that same commit, with internet disabled. Watch the D1 job state and read the private Kaggle notebook's actual results.
4. Only after a successful canary, raise the project GPU allowance and approve GPU jobs within the shared 30-hour Kaggle budget. Modal stays disabled until its separate integration is ready.

**Fail closed:** The code path for `the-code-learner/CORTEX` never falls back to `raw.githubusercontent.com`; missing app installation, token, repository restriction, or SHA validation blocks the job before submission to Kaggle.

## Limits and privacy

- The current dispatcher accepts a **single pinned Python `.py` entry script** up to 128 KiB, not a whole checkout or model artifact. Full CORTEX 24B training will require a separately designed private multi-file transfer/checkpoint path (for example signed R2 objects with narrow lifetime and integrity checks) before it can run real multi-module sources. Do not attempt to force large confidential datasets into a single notebook.
- The GitHub App is not the bottleneck for the 24B model; the limits are Worker notebook packaging, Kaggle compute quota, dataset sizes, and the compute provider's environment. Installation/API rate limits still exist.
- The repo remains private on GitHub, but code placed into a **private Kaggle notebook is visible to the Kaggle service and anyone separately authorized on the Kaggle account**. Do not send secrets to notebooks or expose private source through notebook outputs.
- The code checks Git blob SHA-1 against content, uses HTTPS GitHub API, scopes the temporary installation token to read-only access, fixes a commit SHA, checks content sizes and UTF-8, and never saves installation tokens in D1.
- Revocation is possible by uninstalling the GitHub App, removing its Worker secret, or disabling the Cloudflare project in D1.

## Local tests (NO Actions)

Run with Node.js 22+:

    node --test ci/cloudflare/kaggle-autolaunch/github-app-source.test.mjs

The tests generate ephemeral RSA keys, verify PKCS#1 and PKCS#8 JWT signing, check read-only token scoping and Git blob integrity, and confirm the private CORTEX path never attempts a public fallback. They do not connect to GitHub or consume a Kaggle GPU.

Implementation: `github-app-source.mjs`, wired into `compute-mcp.mjs`. Live deployment and credentials must be verified before treating private access as functional.
