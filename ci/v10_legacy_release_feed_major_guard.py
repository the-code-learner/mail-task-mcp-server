"""Fail-closed v9 legacy GitHub Release publisher MAJOR ceiling.

Existing deployed v9 bootstrap and stable/beta updater look at one shared
GitHub Releases feed and have NO major-9 ceiling. Publishing a v10 stable
or beta GitHub Release to this SAME feed can silently switch an existing
v9 Portainer instance even if the repository YAML was later renamed.

This gate can only authorize publishing exact v9 (9.X.Y[-beta.N]) to the
EXISTING legacy feed. ALL v10, tag aliases, other major, malformed versions,
and ambiguous/mutated old bootstrap/updater source are denied before tag or
release creation. It does NOT create a v10 feed, authorize production v10,
or change an already-deployed Compose YAML.

No network, no release API, no Docker, no Git mutation or secrets.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
from typing import Any

_LEGACY_REPO="the-code-learner/mail-task-mcp-server"
_VERSION=re.compile(
    r"(?P<major>[1-9][0-9]*)\."
    r"(?P<minor>0|[1-9][0-9]*)\."
    r"(?P<patch>0|[1-9][0-9]*)"
    r"(?P<beta>-beta\.(?:[1-9][0-9]*))?\Z"
)
_REQUIRED_BOOT=(
    'POSTMASTER_VERSION: latest',
    'https://api.github.com/repos/{repo}/releases?per_page=100',
    'if release.get("draft") or release.get("prerelease"):',
    're.fullmatch(r"v([0-9]+)\\.',
    'print(max(candidates, key=lambda item: item[0])[1])',
)
_REQUIRED_BETA=(
    "STABLE_AND_BETA",
    "parse_release_tag(",
    'major,minor,patch,beta=match.groups()',
    "def release_tags(",
    'if kind=="beta" and channel==STABLE:',
)


class V10LegacyFeedPublicationDenied(RuntimeError):
    """Fixed safe refusal with no version or release secret echoed."""


def _deny()->None:
    raise V10LegacyFeedPublicationDenied(
        "legacy v9 GitHub release feed refused a non-v9 or unverified publication"
    )


def audit_legacy_v9_publication_candidate(
    *, version:str, channel:str, repository:str,
    source_root:Path, explicit_legacy_v9_only:bool=False,
)->dict[str,Any]:
    if (
        explicit_legacy_v9_only is not True
        or type(version) is not str
        or type(channel) is not str
        or channel not in ("stable","beta")
        or type(repository) is not str
        or repository!=_LEGACY_REPO
        or not isinstance(source_root,Path) or not source_root.is_absolute()
        or source_root.is_symlink() or not source_root.is_dir()
    ):
        _deny()
    match=_VERSION.fullmatch(version)
    if (
        match is None
        or int(match.group("major"))!=9
        or (match.group("beta") is None)!=(channel=="stable")
    ):
        _deny()
    try:
        boot=source_root/"postmaster-mcp.yml"
        beta=source_root/"src/postmaster/release_channels_v986.py"
        if (
            boot.is_symlink() or beta.is_symlink()
            or not boot.is_file() or not beta.is_file()
            or boot.stat().st_size>256*1024
            or beta.stat().st_size>24*1024
        ):
            _deny()
        boot_src=boot.read_text(encoding="utf-8")
        beta_src=beta.read_text(encoding="utf-8")
        if (
            not all(part in boot_src for part in _REQUIRED_BOOT)
            or not all(part in beta_src for part in _REQUIRED_BETA)
        ):
            # A different major resolver/legacy source needs a NEW audit,
            # never rely on accidentally missing a negative case.
            _deny()
        if (
            'REPO: the-code-learner/mail-task-mcp-server' not in boot_src
            and 'REPO: "the-code-learner/mail-task-mcp-server"' not in boot_src
        ):
            # Other re-pointed legacy feeds need an independent review.
            _deny()
    except (OSError,UnicodeError,ValueError):
        _deny()
    return {
        "kind":"postmaster.v10.preproduction.legacy-v9-feed-publication-fence.v1",
        "legacy_release_repo":repository,
        "candidate_release_major":9,
        "legacy_stable_or_beta_channel":channel,
        "active_legacy_bootstrap_and_updater_audited":True,
        "legacy_v9_publication_allowed":True,
        "v10_github_release_in_legacy_feed_allowed":False,
        "v10_feed_available":False,
        "v10_publication_authorized":False,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


def main()->int:
    parser=argparse.ArgumentParser(
        description="Only existing v9 major allowed in legacy GitHub Releases"
    )
    parser.add_argument("--version",required=True)
    parser.add_argument("--channel",choices=("stable","beta"),required=True)
    parser.add_argument("--repository",default=_LEGACY_REPO)
    parser.add_argument("--repo-root",type=Path,required=True)
    parser.add_argument("--explicit-legacy-v9-only",action="store_true")
    args=parser.parse_args()
    try:
        result=audit_legacy_v9_publication_candidate(
            version=args.version,channel=args.channel,
            repository=args.repository,
            source_root=args.repo_root.resolve(strict=True),
            explicit_legacy_v9_only=args.explicit_legacy_v9_only,
        )
    except (V10LegacyFeedPublicationDenied,OSError,ValueError):
        print("legacy v9 release feed refuses major/selector mismatch",
              file=sys.stderr)
        return 71
    print(json.dumps(result,sort_keys=True,separators=(",",":")))
    return 0


if __name__=="__main__":
    sys.exit(main())
