"""Exact canonical-source policy for optional unsigned OCI review retention."""
import argparse
import re
import sys

_REPO="the-code-learner/mail-task-mcp-server"
_CANONICAL="refs/heads/integration/v10-oss-consolidated-preproduction-20261212"
_PREFIX="refs/heads/review/v10-oci-"
_SHA=re.compile(r"[0-9a-f]{40}\Z")


def require_review_source(*,event,repository,ref,github_sha,checkout_sha,canonical_sha,
                          expected_manual_sha=""):
    """No mutation or network; the caller must independently obtain canonical tip."""
    if (repository!=_REPO or any(type(x) is not str or _SHA.fullmatch(x) is None
            for x in (github_sha,checkout_sha,canonical_sha))
        or github_sha!=checkout_sha or github_sha!=canonical_sha):
        raise PermissionError("v10 review source refused")
    if event=="push":
        if ref!=_PREFIX+github_sha or expected_manual_sha!="":
            raise PermissionError("v10 review source refused")
    elif event=="workflow_dispatch":
        if ref!=_CANONICAL or expected_manual_sha!=github_sha:
            raise PermissionError("v10 review source refused")
    else:
        raise PermissionError("v10 review source refused")
    return github_sha


def main():
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    for n in ("event","repository","ref","github-sha","checkout-sha","canonical-sha"):
        p.add_argument("--"+n,required=True)
    p.add_argument("--expected-manual-sha",default="")
    try:
        require_review_source(**vars(p.parse_args()))
        return 0
    except PermissionError:
        print("v10 review source refused",file=sys.stderr)
        return 71


if __name__=="__main__":
    raise SystemExit(main())
