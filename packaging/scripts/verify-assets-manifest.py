#!/usr/bin/env python3
"""Offline verifier and pin resolver for Claude Guard packaging/assets-manifest.json."""

import argparse
import hashlib
import json
import os
import stat
import sys
from pathlib import Path

REQUIRED_TARGETS = ("darwin-arm64", "darwin-amd64", "windows-amd64")
REQUIRED_GEO_ASSETS = ("geoip.metadb", "geosite.dat")


def is_valid_sha256_hex(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in "0123456789abcdefABCDEF" for ch in value)
    )


def validate_single_basename(value: object, field_name: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"manifest field `{field_name}` must be a non-empty string")
    if "/" in value or "\\" in value or value in (".", ".."):
        raise ValueError(
            f"manifest field `{field_name}` must be a single safe filename without path separators: {value!r}"
        )
    if Path(value).name != value:
        raise ValueError(
            f"manifest field `{field_name}` resolved unexpectedly beyond filename: {value!r}"
        )
    return value


def validate_manifest_schema(manifest: object) -> None:
    if not isinstance(manifest, dict):
        raise ValueError("manifest root must be a JSON object")
    if manifest.get("schema_version") != 1:
        raise ValueError(f"unsupported manifest schema_version: {manifest.get('schema_version')!r}")

    mihomo = manifest.get("mihomo")
    if not isinstance(mihomo, dict):
        raise ValueError("manifest missing `mihomo` object")
    if not isinstance(mihomo.get("version"), str) or not mihomo["version"].strip():
        raise ValueError("manifest `mihomo.version` must be a non-empty string")

    targets = mihomo.get("targets")
    if not isinstance(targets, dict):
        raise ValueError("manifest missing `mihomo.targets` object")
    for req_target in REQUIRED_TARGETS:
        if req_target not in targets:
            raise ValueError(f"manifest missing required target `{req_target}`")

    for target_name, spec in targets.items():
        if not isinstance(spec, dict):
            raise ValueError(f"target `{target_name}` entry must be a JSON object")
        validate_single_basename(spec.get("archive_name"), f"{target_name}.archive_name")
        validate_single_basename(
            spec.get("install_binary_name"), f"{target_name}.install_binary_name"
        )
        stage_names = spec.get("stage_binary_names")
        if not isinstance(stage_names, list) or not stage_names:
            raise ValueError(f"`{target_name}.stage_binary_names` must be a non-empty list")
        for idx, cand in enumerate(stage_names):
            validate_single_basename(cand, f"{target_name}.stage_binary_names[{idx}]")

        for size_key in ("archive_size", "binary_size"):
            sz = spec.get(size_key)
            if not isinstance(sz, int) or isinstance(sz, bool) or sz <= 0:
                raise ValueError(f"`{target_name}.{size_key}` must be a positive integer")
        for hash_key in ("archive_sha256", "binary_sha256"):
            if not is_valid_sha256_hex(spec.get(hash_key)):
                raise ValueError(f"`{target_name}.{hash_key}` must be a 64-hex SHA-256 string")

    geo_section = manifest.get("geo_databases")
    if not isinstance(geo_section, dict):
        raise ValueError("manifest missing `geo_databases` object")
    geo_assets = geo_section.get("assets")
    if not isinstance(geo_assets, dict):
        raise ValueError("manifest missing `geo_databases.assets` object")
    for req_geo in REQUIRED_GEO_ASSETS:
        if req_geo not in geo_assets:
            raise ValueError(f"manifest missing required geo asset `{req_geo}`")
    for geo_name, geo_spec in geo_assets.items():
        if not isinstance(geo_spec, dict):
            raise ValueError(f"geo asset `{geo_name}` entry must be a JSON object")
        validate_single_basename(geo_spec.get("filename"), f"geo_databases.assets.{geo_name}.filename")
        sz = geo_spec.get("size")
        if not isinstance(sz, int) or isinstance(sz, bool) or sz <= 0:
            raise ValueError(f"geo asset `{geo_name}.size` must be a positive integer")
        if not is_valid_sha256_hex(geo_spec.get("sha256")):
            raise ValueError(f"geo asset `{geo_name}.sha256` must be a 64-hex SHA-256 string")


def sha256_regular_file_nofollow(path: Path, stage_dir_resolved: Path, label: str) -> tuple[str, int]:
    # Verify filename resolution stays strictly inside stage_dir and reject symlinks cleanly.
    if path.parent.resolve() != stage_dir_resolved:
        raise ValueError(f"{label} parent escaped stage directory: {path}")
    try:
        lstat_res = os.lstat(path)
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"missing {label}: {path}") from exc
    if stat.S_ISLNK(lstat_res.st_mode):
        raise ValueError(f"{label} MUST NOT be a symlink: {path}")
    if not stat.S_ISREG(lstat_res.st_mode):
        raise ValueError(f"{label} must be a regular file (found mode {oct(lstat_res.st_mode)}): {path}")

    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, open_flags)
    try:
        fstat_res = os.fstat(fd)
        if not stat.S_ISREG(fstat_res.st_mode):
            raise ValueError(f"{label} opened descriptor is not a regular file: {path}")
        if (fstat_res.st_dev, fstat_res.st_ino) != (lstat_res.st_dev, lstat_res.st_ino):
            raise ValueError(f"{label} changed inode concurrently during open: {path}")
        h = hashlib.sha256()
        total = 0
        with os.fdopen(fd, "rb", closefd=True) as f:
            fd = -1
            while True:
                chunk = f.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                h.update(chunk)
        return h.hexdigest(), total
    finally:
        if fd >= 0:
            os.close(fd)


def verify_exact_file(
    path: Path, stage_dir_resolved: Path, expected_sha256: str, expected_size: int, label: str
) -> str:
    actual_sha, actual_size = sha256_regular_file_nofollow(path, stage_dir_resolved, label)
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
        try:
            st = os.lstat(p)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"{label} candidate MUST NOT be a symlink: {p}")
        if stat.S_ISREG(st.st_mode):
            return p
    raise FileNotFoundError(
        f"missing regular extracted {label} in {stage_dir} (checked: {', '.join(candidates)})"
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
        "--mihomo-only",
        action="store_true",
        help="Verify and report only the pinned mihomo inputs for formal user-mode packaging",
    )
    parser.add_argument(
        "--print-pins",
        action="store_true",
        help="Print verified target pins as JSON to stdout after verification succeeds",
    )
    args = parser.parse_args()

    try:
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
        validate_manifest_schema(manifest)
    except Exception as exc:
        print(f"ERROR: invalid manifest {args.manifest}: {exc}", file=sys.stderr)
        return 2

    stage_dir: Path = args.stage_dir
    try:
        stage_lstat = os.lstat(stage_dir)
    except FileNotFoundError:
        print(f"ERROR: stage directory does not exist: {stage_dir}", file=sys.stderr)
        return 2
    if stat.S_ISLNK(stage_lstat.st_mode) or not stat.S_ISDIR(stage_lstat.st_mode):
        print(f"ERROR: stage path must be a real non-symlink directory: {stage_dir}", file=sys.stderr)
        return 2
    stage_dir_resolved = stage_dir.resolve()

    targets_map = manifest["mihomo"]["targets"]
    selected_targets = list(targets_map.keys()) if args.target == "all" else [args.target]
    geo_assets = {} if args.mihomo_only else manifest["geo_databases"]["assets"]

    verified_records = []
    errors = []

    for target_name in selected_targets:
        spec = targets_map[target_name]
        if not args.skip_archives:
            archive_path = stage_dir / spec["archive_name"]
            try:
                verify_exact_file(
                    archive_path,
                    stage_dir_resolved,
                    spec["archive_sha256"],
                    spec["archive_size"],
                    f"{target_name} archive",
                )
                verified_records.append(
                    (
                        f"{target_name} archive",
                        archive_path.name,
                        spec["archive_sha256"],
                        spec["archive_size"],
                    )
                )
            except Exception as exc:
                errors.append(str(exc))

        try:
            bin_path = resolve_stage_binary(
                stage_dir, spec["stage_binary_names"], f"{target_name} binary"
            )
            verify_exact_file(
                bin_path,
                stage_dir_resolved,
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
                stage_dir_resolved,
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
            "release_gate": spec.get("release_gate", "standard"),
        }
        if geo_assets:
            out.update({
                "geoip_path": os.fspath(stage_dir / geo_assets["geoip.metadb"]["filename"]),
                "geoip_sha256": geo_assets["geoip.metadb"]["sha256"],
                "geosite_path": os.fspath(stage_dir / geo_assets["geosite.dat"]["filename"]),
                "geosite_sha256": geo_assets["geosite.dat"]["sha256"],
            })
        print(json.dumps(out, indent=2))
        return 0

    print(f"Verified {len(verified_records)} staged asset(s) against {args.manifest}:")
    for label, name, digest, size in verified_records:
        print(f"  OK  {label:24s} ({name}, {size} bytes) sha256={digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
