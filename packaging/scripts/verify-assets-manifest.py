#!/usr/bin/env python3
"""Offline verifier and pin resolver for Claude Guard packaging/assets-manifest.json."""

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path


def sha256_file(path: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            h.update(chunk)
    return h.hexdigest(), total


def verify_exact_file(path: Path, expected_sha256: str, expected_size: int, label: str) -> str:
    if not path.is_file():
        raise FileNotFoundError(f"missing {label}: {path}")
    actual_sha, actual_size = sha256_file(path)
    if actual_size != expected_size:
        raise ValueError(
            f"{label} size mismatch at {path}: expected {expected_size} bytes, got {actual_size}"
        )
    if actual_sha.lower() != expected_sha256.lower():
        raise ValueError(
            f"{label} SHA-256 mismatch at {path}: expected {expected_sha256}, got {actual_sha}"
        )
    return actual_sha


def resolve_stage_binary(stage_dir: Path, candidates: list[str], label: str) -> Path:
    for name in candidates:
        p = stage_dir / name
        if p.is_file():
            return p
    raise FileNotFoundError(
        f"missing extracted {label} in {stage_dir} (checked: {', '.join(candidates)})"
    )


def main() -> int:
    default_manifest = Path(__file__).resolve().parent.parent / "assets-manifest.json"
    parser = argparse.ArgumentParser(
        description="Verify staged mihomo v1.19.34 and offline Geo assets against packaging/assets-manifest.json"
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=default_manifest,
        help=f"Path to assets-manifest.json (default: {default_manifest})",
    )
    parser.add_argument(
        "--stage-dir",
        type=Path,
        required=True,
        help="Directory containing downloaded archives, extracted mihomo binaries, geoip.metadb, and geosite.dat",
    )
    parser.add_argument(
        "--target",
        default="all",
        choices=["all", "darwin-arm64", "darwin-amd64", "windows-amd64"],
        help="Target binary to verify (default: all)",
    )
    parser.add_argument(
        "--skip-archives",
        action="store_true",
        help="Skip verifying .gz/.zip archive files (verify extracted binaries and Geo DBs only)",
    )
    parser.add_argument(
        "--print-pins",
        action="store_true",
        help="Print verified target pins as JSON to stdout after verification succeeds",
    )
    args = parser.parse_args()

    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    stage_dir: Path = args.stage_dir
    if not stage_dir.is_dir():
        print(f"ERROR: stage directory does not exist: {stage_dir}", file=sys.stderr)
        return 2

    targets_map = manifest["mihomo"]["targets"]
    selected_targets = list(targets_map.keys()) if args.target == "all" else [args.target]
    geo_assets = manifest["geo_databases"]["assets"]

    verified_records = []
    errors = []

    for target_name in selected_targets:
        spec = targets_map[target_name]
        if not args.skip_archives:
            archive_path = stage_dir / spec["archive_name"]
            if archive_path.exists() or args.target == "all":
                try:
                    verify_exact_file(
                        archive_path,
                        spec["archive_sha256"],
                        spec["archive_size"],
                        f"{target_name} archive",
                    )
                    verified_records.append(
                        (f"{target_name} archive", archive_path.name, spec["archive_sha256"], spec["archive_size"])
                    )
                except Exception as exc:
                    errors.append(str(exc))

        try:
            bin_path = resolve_stage_binary(
                stage_dir, spec["stage_binary_names"], f"{target_name} binary"
            )
            verify_exact_file(
                bin_path,
                spec["binary_sha256"],
                spec["binary_size"],
                f"{target_name} binary",
            )
            verified_records.append(
                (f"{target_name} binary", bin_path.name, spec["binary_sha256"], spec["binary_size"])
            )
        except Exception as exc:
            errors.append(str(exc))

    for geo_name, geo_spec in geo_assets.items():
        geo_path = stage_dir / geo_spec["filename"]
        try:
            verify_exact_file(
                geo_path,
                geo_spec["sha256"],
                geo_spec["size"],
                geo_name,
            )
            verified_records.append(
                (geo_name, geo_path.name, geo_spec["sha256"], geo_spec["size"])
            )
        except Exception as exc:
            errors.append(str(exc))

    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1

    if args.print_pins:
        if args.target == "all":
            print("ERROR: --print-pins requires a specific --target", file=sys.stderr)
            return 2
        spec = targets_map[args.target]
        bin_path = resolve_stage_binary(stage_dir, spec["stage_binary_names"], args.target)
        out = {
            "target": args.target,
            "mihomo_version": manifest["mihomo"]["version"],
            "mihomo_binary_path": os.fspath(bin_path),
            "mihomo_sha256": spec["binary_sha256"],
            "geoip_path": os.fspath(stage_dir / geo_assets["geoip.metadb"]["filename"]),
            "geoip_sha256": geo_assets["geoip.metadb"]["sha256"],
            "geosite_path": os.fspath(stage_dir / geo_assets["geosite.dat"]["filename"]),
            "geosite_sha256": geo_assets["geosite.dat"]["sha256"],
            "release_gate": spec.get("release_gate", "standard"),
        }
        print(json.dumps(out, indent=2))
        return 0

    print(f"Verified {len(verified_records)} staged asset(s) against {args.manifest}:")
    for label, name, digest, size in verified_records:
        print(f"  OK  {label:24s} ({name}, {size} bytes) sha256={digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
