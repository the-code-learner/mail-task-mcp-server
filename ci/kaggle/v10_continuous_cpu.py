"""Postmaster v10 CPU validation on Kaggle, launched from authenticated D1.

The Cloudflare Worker injects APPROVED_SHA and APPROVED_REPO as a *separate*
code cell in the same private notebook (no tokens). Only the exact immutable
GitHub commit is accepted. No GitHub Actions or access to live Postmaster.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
import runpy
import sys
import tempfile
import urllib.request

sha = globals().get("POSTMASTER_APPROVED_SHA")
repository = globals().get("POSTMASTER_APPROVED_REPO")
path = globals().get("POSTMASTER_SOURCE_PATH")
if (not isinstance(sha, str) or not re.fullmatch(r"[a-f0-9]{40}", sha)
    or repository != "the-code-learner/mail-task-mcp-server"
    or path != "ci/kaggle/v10_continuous_cpu.py"):
    raise RuntimeError("unapproved v10 Kaggle CPU metadata; fail closed")
# The original template checks git checkout HEAD against the same SHA.
# This stage only fetches the exact commit's reviewed build recipe, never a
# moving branch or attacker-supplied path. Cloning the corresponding branch
# later is pinned by the template's actual HEAD verification.
template_url = (
    "https://raw.githubusercontent.com/" + repository + "/" +
    sha + "/ci/kaggle/kernel-template.py"
)
request = urllib.request.Request(
    template_url, headers={"Accept": "text/plain", "Cache-Control":"no-store"}
)
with urllib.request.urlopen(request, timeout=30) as response:
    if response.geturl() != template_url:
        raise RuntimeError("untrusted redirect for reviewed CPU recipe")
    recipe_bytes = response.read(150_001)
if len(recipe_bytes) > 150_000 or len(recipe_bytes) < 4000:
    raise RuntimeError("unexpected approved CPU recipe size")
recipe = recipe_bytes.decode("utf-8", errors="strict")

markers = {
    "__SOURCE_SHA__": sha,
    "__SOURCE_BRANCH__": "ci/v10-kaggle-cpu-t4-offload-manual-only",
    "__MODE__": "cpu",
    "__T4_SOAK_SECONDS__": "0",
}
for marker, replacement in markers.items():
    if recipe.count(marker) != 1:
        raise RuntimeError("untrusted or obsolete Kaggle template placeholder")
    recipe = recipe.replace(marker,replacement)
if re.search(r"__(?:SOURCE_SHA|SOURCE_BRANCH|MODE|T4_SOAK_SECONDS)__",recipe):
    raise RuntimeError("unreplaced reviewed CPU recipe placeholder")

working = Path("/kaggle/working") if Path("/kaggle/working").is_dir() else Path(
    tempfile.mkdtemp(prefix="postmaster-v10-cpu-")
)
generated = working / "postmaster-v10-approved-cpu.py"
# CREATE_NEW forbids inheriting a stale kernel/source from an earlier run.
with generated.open("x", encoding="utf-8") as stream:
    stream.write(recipe)
print(json.dumps({
    "runner": "Postmaster v10 pinned CPU validator",
    "approved_sha": sha,
    "source": repository,
    "using_kaggle_cpu":True,
    "github_actions_used":False,
}),flush=True)
runpy.run_path(str(generated),run_name="__main__")
