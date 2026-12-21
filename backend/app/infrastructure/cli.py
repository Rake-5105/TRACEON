"""Local EML analysis, dataset checks, and atomic publication of official MMDB inputs."""

import argparse
import json
import os
import shutil
import tempfile
import time
from pathlib import Path

from app.features import parse_message
from app.forensics.analysis import analyse
from app.forensics.headers import MAX_MIME

from .analysis import LINK_CAP, POLICY, VERSION, lookup, occurrences
from .provider import DEFAULT, EDITIONS, MAX_AGE, LocalProvider, metadata, utc


def local_path(path: Path) -> Path:
    absolute = path.absolute()
    if str(absolute).startswith(("\\\\", "//")) or any(
        item.is_symlink() or item.is_junction() for item in (absolute, *absolute.parents)
    ):
        raise ValueError("expected_local_path")
    return absolute


def publish(source: Path, kind: str, root: Path, digest: str | None = None) -> dict[str, object]:
    source = local_path(source)
    root = local_path(root)
    original = metadata(source, kind)
    if time.time() >= original["build"] + MAX_AGE:
        raise ValueError("database_stale")
    root.mkdir(parents=True, exist_ok=True)
    registry = root / "sources.json"
    with tempfile.TemporaryDirectory(prefix="stage-", dir=root) as staging:
        incoming = Path(staging) / "input.mmdb"
        shutil.copyfile(source, incoming)
        info = metadata(incoming, kind)
        if original["sha256"] != info["sha256"] or (
            digest is not None and info["sha256"] != digest.lower()
        ):
            raise ValueError("checksum_mismatch")
        manifest = {}
        if registry.is_file():
            if registry.stat().st_size >= 16384:
                raise ValueError("invalid_source_registry")
            manifest = json.loads(registry.read_bytes())
            if not isinstance(manifest, dict):
                raise ValueError("invalid_source_registry")
        manifest[kind] = info
        destination = local_path(root / f"{info['sha256']}.mmdb")
        if not destination.exists():
            os.replace(incoming, destination)
        elif metadata(destination, kind)["sha256"] != info["sha256"]:
            raise ValueError("installed_checksum_mismatch")
        pending = Path(staging) / "sources.json"
        pending.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        os.replace(pending, registry)
    return info


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--root", type=Path, default=Path(os.getenv("TRACEON_GEO_DIR", str(DEFAULT)))
    )
    commands = parser.add_subparsers(dest="command", required=True)
    install = commands.add_parser("install")
    install.add_argument("kind", choices=EDITIONS)
    install.add_argument("file", type=Path)
    install.add_argument("--sha256")
    commands.add_parser("status")
    eml = commands.add_parser("eml")
    eml.add_argument("--consent", action="store_true", required=True)
    eml.add_argument("--review-claims", action="store_true")
    eml.add_argument("file", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "install":
            result = publish(args.file, args.kind, args.root, args.sha256)
        else:
            provider = LocalProvider(local_path(args.root))
            try:
                if args.command == "status":
                    result = provider.health()
                else:
                    with local_path(args.file).open("rb") as stream:
                        raw = stream.read(MAX_MIME + 1)
                    if not 0 < len(raw) <= MAX_MIME:
                        raise ValueError("invalid_message_size")
                    when = utc(time.time())
                    forensic = analyse(raw, "manual_eml", when)
                    links = parse_message(raw).links or ()
                    result = lookup(
                        dict(
                            schema=VERSION,
                            policy=POLICY,
                            provenance=forensic["provenance"],
                            forensic_parser=forensic["parser"],
                            forensic_policy=forensic["policy"],
                            external=False,
                            link_limit_reached=len(links) > LINK_CAP,
                            observations=occurrences(
                                forensic, links, review_claims=args.review_claims
                            ),
                        ),
                        provider,
                    )
            finally:
                provider.close()
    except Exception:
        parser.exit(
            1, "Local input or source validation failed. Check edition, age, path and hash.\n"
        )
    print(json.dumps(result, indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
