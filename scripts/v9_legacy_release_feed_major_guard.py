"""Independent deny-by-default compatibility guard for legacy v9 Release feed.

Postmaster v9 bootstrap configs (including copies already installed in
Portainer) read the GitHub Releases list from THIS source repository.
Unmodified old v9 YAML stable/beta selectors can select a numerically
higher v10 tag. No code change in a future GitHub commit can retroactively
patch an already installed v9 YAML. Therefore the ONLY safe publish path
is to permanently restrict THIS repository's legacy GitHub Release feed
to v9.x, and publish v10 OCI elsewhere via its independent signed feed.

This script is an offline CI/host prepublication guard only. It never
publishes, updates runtime settings, contacts GitHub or changes data.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import re


_STABLE=re.compile(r"9\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\Z")
_BETA=re.compile(r"9\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)-beta\.[1-9][0-9]*\Z")


class LegacyV9ReleaseFeedDenied(ValueError):
    """Fixed refusal: no new v10 tag on the legacy Releases feed."""


def permit_legacy_v9_publish_version(
    version:str,*,channel:str,version_file:Path|None=None,
)->str:
    if (
        type(version) is not str
        or type(channel) is not str
        or channel not in {"stable","beta"}
        or (version_file is not None and not isinstance(version_file,Path))
        or not (_STABLE if channel=="stable" else _BETA).fullmatch(version)
    ):
        raise LegacyV9ReleaseFeedDenied(
            "legacy GitHub Release feed MUST publish only exact major-9 tags"
        )
    if version_file is not None:
        try:
            actual=version_file.read_text(encoding="utf-8").strip()
        except (OSError,UnicodeError):
            raise LegacyV9ReleaseFeedDenied("legacy v9 VERSION unavailable") from None
        if actual!=version:
            raise LegacyV9ReleaseFeedDenied("legacy v9 release and VERSION mismatch")
    return "v"+version


def main()->int:
    parser=argparse.ArgumentParser(
        description="Refuse all v10 release candidates in the legacy v9 feed"
    )
    parser.add_argument("--channel",choices=("stable","beta"),required=True)
    parser.add_argument("--version",required=True)
    parser.add_argument("--version-file",default="VERSION")
    args=parser.parse_args()
    try:
        version=permit_legacy_v9_publish_version(
            args.version,channel=args.channel,
            version_file=Path(args.version_file),
        )
    except LegacyV9ReleaseFeedDenied as exc:
        parser.exit(2,str(exc)+"; use the distinct signed v10 OCI feed\n")
    print("Approved v9-only legacy GitHub Release:",version)
    return 0


if __name__=="__main__":
    raise SystemExit(main())
