# Compute MCP — multi-repository Kaggle and Modal operations

The maintained operational guide is [MCP_MULTI_REPO.md](../ci/cloudflare/kaggle-autolaunch/MCP_MULTI_REPO.md).

It describes account-authenticated Cloudflare D1 orchestration, the CORTEX private GitHub App adapter, shared Kaggle quota, dual Modal workspace Proxy Auth, monthly CPU-only budget gates, and precisely what has *not* passed live end-to-end testing.

The immutable historical commit link is an archived snapshot, not an automatically updated operations guide.

Latest continuation (7 Dec 2026): Modal CPU end-to-end COMPLETE; Cloudflare Worker v37 adds a read-only existing-original-EP2 2×T4 Kaggle evidence monitor, with GPU PASS withheld until source-and-rank proof is verified.

Latest GPU evidence (7 Dec 2026): existing original CORTEX Tiny mHC/KDA/TopK EP2 notebook passed independent 2×Tesla T4 CUDA/NCCL, gradient, AdamW CPU offload and cache proof, immutable private report SHA in the canonical guide. This is NOT a trained full 24B model.

**Modal physical GPU hardware verified (7 Dec 2026):** source-pinned secondary app requested 1×Tesla T4 via Cloudflare, completed real CUDA driver/memory roundtrip and independently verified the SHA-256 report. Next 2×T4 and 1×L4 profile-selection proofs are queued (not yet passed). CPU Modal, Kaggle Tiny EP2 and neural 24B training are separate evidence domains. Full details in canonical multi-repo runbook.
