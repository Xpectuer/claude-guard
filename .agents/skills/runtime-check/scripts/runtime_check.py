#!/usr/bin/env python3
"""Deterministic helper for create-runtime-check.

inventory diffs content (not Git HEAD) and reports changes/recheck reasons.
validate checks index, maps, cross references, checker configs, and frontmatter.
run executes one checker only with --authorized, bounded output, and a timeout.
Exit codes: inventory 0/2; validate 0 valid/1 violations/2 cannot validate;
run 0 PASS/1 FAIL/2 UNVERIFIED. Own artifacts, VCS/dependency/build/cache
directories, credentials, binary files, and escaping symlinks are excluded and
recorded; symlinked directories are not followed. Maps use one "# domain" H1
and "## F-*" sections with exactly "- feature:", "- reach:", "- proof:".
inventory/run are stdlib-only; validate needs PyYAML 6.x for frontmatter.
"""
from __future__ import annotations
import argparse
import codecs
import hashlib
import json
import math
import os
import re
import selectors
import signal
import subprocess
import sys
import time
from pathlib import Path, PurePosixPath
SCHEMA = 1
INDEX = "docs/runtime-check/index.json"
MAPS = "docs/runtime-check/maps"
SKILL = ".agents/skills/runtime-check/SKILL.md"
OWN = ("docs/runtime-check", "scripts/runtime-check", ".agents/skills/runtime-check")
EXCLUDED_DIRS = set(".git .hg .svn .bzr node_modules bower_components vendor pods .venv venv site-packages __pycache__ .pytest_cache .mypy_cache .ruff_cache .tox .nox .cache .gradle .terraform .yarn dist build target obj out coverage htmlcov .next .nuxt .svelte-kit .turbo .parcel-cache".split())
CREDENTIAL_NAMES = set(".netrc .npmrc .pypirc .git-credentials .htpasswd .envrc id_rsa id_dsa id_ecdsa id_ed25519 credentials.json credentials.yaml credentials.yml secrets.json secrets.yaml secrets.yml".split())
CREDENTIAL_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx")
TEXT_SUFFIXES = set(".c .cfg .conf .cpp .cs .css .csv .go .h .hpp .html .ini .java .js .json .jsx .kt .md .mdx .php .properties .proto .py .rb .rs .rst .sh .sql .svg .swift .toml .ts .tsx .txt .vue .xml .yaml .yml".split())
FEATURE_ID = re.compile(r"^F-[A-Za-z0-9][A-Za-z0-9._-]*$")
CHECKER_ID = re.compile(r"^C-[A-Za-z0-9][A-Za-z0-9._-]*$")
HASH = re.compile(r"^[0-9a-fA-F]{64}$")
ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
FIELD = re.compile(r"^-\s+(feature|reach|proof):\s*(.*)$")
CAPTURE, CHUNK = 256 * 1024, 64 * 1024
def emit(payload: dict) -> None:
    json.dump(payload, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")
def rel(raw) -> str:
    if not isinstance(raw, str):
        raise ValueError("path must be a string")
    text = raw.strip().replace("\\", "/")
    if not text or "\x00" in text or text.startswith("/") or re.match(r"^[A-Za-z]:/", text):
        raise ValueError("path must be project-relative and non-empty")
    parts = [part for part in PurePosixPath(text).parts if part not in ("", ".")]
    if not parts or ".." in parts:
        raise ValueError("path must stay inside the project")
    return "/".join(parts)
def safe_rel(raw):
    try:
        return rel(raw)
    except ValueError:
        return None
def under(path: str, prefix: str) -> bool:
    return prefix == "" or path == prefix or path.startswith(prefix + "/")
def inside(root: Path, path: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except (OSError, ValueError):
        return False
def relative(root: Path, path: Path) -> str:
    return path.resolve().relative_to(root.resolve()).as_posix()
def unique_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError(f"duplicate JSON key: {key}")
        value[key] = item
    return value
def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique_object)
def is_credential(name: str) -> bool:
    lower = name.lower()
    return lower in CREDENTIAL_NAMES or lower.endswith(CREDENTIAL_SUFFIXES) or (
        lower.startswith(".env")
        and lower not in {".env.example", ".env.sample", ".env.template", ".env.docs"}
    ) or (lower.startswith(("credentials.", "secrets.")) and lower.rsplit(".", 1)[-1] in {"json", "yaml", "yml", "toml", "ini"})
def classify(path: Path) -> tuple[str, str | None]:
    digest = hashlib.sha256()
    decoder = codecs.getincrementaldecoder("utf-8")()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                if b"\x00" in chunk:
                    return "binary", None
                decoder.decode(chunk)
                digest.update(chunk)
            decoder.decode(b"", final=True)
    except UnicodeDecodeError:
        return "invalid", None
    return "text", digest.hexdigest()
def load_baseline(root: Path, index_rel: str) -> dict:
    path = root / index_rel
    def bad(status: str, reason: str) -> dict:
        return {"status": status, "reason": reason, "inputs": {}, "exclude": []}
    if not path.exists():
        return bad("missing", f"index not found: {index_rel}")
    if not path.is_file() or not inside(root, path):
        return bad("unreadable", "index is not a readable project file")
    try:
        data = read_json(path)
    except (OSError, UnicodeError, ValueError) as exc:
        return bad("invalid", f"index unreadable: {exc}")
    version = data.get("schema_version") if isinstance(data, dict) else None
    if isinstance(version, bool) or not isinstance(version, int):
        return bad("invalid", "schema_version must be an integer")
    if version != SCHEMA:
        return bad("unsupported", f"schema_version {version} is not supported")
    inputs, scope = data.get("inputs"), data.get("scope")
    if not isinstance(inputs, dict) or not isinstance(scope, dict) or not isinstance(scope.get("exclude"), list):
        return bad("invalid", "inputs and scope are invalid")
    clean = {}
    try:
        for raw_path, digest in inputs.items():
            if not isinstance(digest, str) or not HASH.fullmatch(digest):
                raise ValueError("invalid input digest")
            clean[rel(raw_path)] = digest.lower()
        excludes = [rel(item) for item in scope["exclude"]]
    except (TypeError, ValueError) as exc:
        return bad("invalid", f"inputs/scope are invalid: {exc}")
    return {"status": "valid", "reason": "", "inputs": clean, "exclude": sorted(set(excludes))}
def inventory(root: Path, index_rel: str, cli_excludes: list[str]) -> dict:
    baseline = load_baseline(root, index_rel)
    excludes = set(baseline["exclude"]) | set(cli_excludes)
    inputs, excluded, unreadable = {}, [], []
    def skip(path_rel: str, name: str) -> str | None:
        if path_rel == index_rel:
            return "index"
        if any(under(path_rel, item) for item in excludes):
            return "user-exclude"
        if any(under(path_rel, item) for item in OWN):
            return "own-artifact"
        if name.lower() in EXCLUDED_DIRS:
            return "dependency-build-cache"
        if is_credential(name):
            return "credential"
        return None
    def read_file(path_rel: str, path: Path) -> None:
        try:
            kind, digest = classify(path)
        except OSError as exc:
            unreadable.append({"path": path_rel, "reason": f"{type(exc).__name__}: {exc}"})
            return
        if kind == "text" and digest:
            inputs[path_rel] = digest
        elif kind == "invalid" and path.suffix.lower() in TEXT_SUFFIXES:
            unreadable.append({"path": path_rel, "reason": "content is not valid UTF-8"})
        else:
            excluded.append({"path": path_rel, "reason": "binary"})
    def onerror(exc: OSError) -> None:
        name = str(getattr(exc, "filename", "."))
        path_rel = Path(os.path.relpath(name, root)).as_posix() if os.path.isabs(name) else Path(name).as_posix()
        unreadable.append({"path": path_rel, "reason": f"{type(exc).__name__}: {exc}"})
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=onerror):
        directory = Path(dirpath).relative_to(root).as_posix()
        directory = "" if directory == "." else directory
        keep = []
        for name in sorted(dirnames):
            path_rel = f"{directory}/{name}" if directory else name
            reason = skip(path_rel, name)
            if reason:
                excluded.append({"path": path_rel, "reason": reason})
            elif Path(dirpath, name).is_symlink():
                excluded.append({"path": path_rel, "reason": "symlinked-directory"})
            else:
                keep.append(name)
        dirnames[:] = keep
        for name in sorted(filenames):
            path_rel = f"{directory}/{name}" if directory else name
            path = Path(dirpath, name)
            reason = skip(path_rel, name)
            if reason:
                excluded.append({"path": path_rel, "reason": reason})
            elif not path.is_symlink():
                read_file(path_rel, path)
            else:
                target = Path(os.path.realpath(path))
                if not inside(root, target):
                    excluded.append({"path": path_rel, "reason": "symlink-outside-root"})
                elif not target.is_file():
                    unreadable.append({"path": path_rel, "reason": "broken symlink"})
                elif any(part.lower() in EXCLUDED_DIRS for part in PurePosixPath(relative(root, target)).parts) or skip(relative(root, target), target.name):
                    excluded.append({"path": path_rel, "reason": "symlink-target-excluded"})
                else:
                    read_file(path_rel, target)
    reasons = [baseline["reason"]] if baseline["reason"] else []
    if excludes != set(baseline["exclude"]):
        reasons.append("input exclusion scope changed")
    if unreadable:
        reasons.append(f"{len(unreadable)} unreadable input(s)")
    if baseline["status"] != "valid":
        changes = {"added": sorted(inputs), "modified": [], "removed": []}
    else:
        previous = baseline["inputs"]
        added = sorted(set(inputs) - set(previous))
        modified = sorted(p for p in set(inputs) & set(previous) if inputs[p] != previous[p])
        lost = sorted(set(previous) - set(inputs))
        unreadable_paths = {item["path"] for item in unreadable}
        removed = [
            p for p in lost
            if not any(under(p, item) for item in unreadable_paths)
            and not (root / p).exists() and not (root / p).is_symlink()
        ]
        if len(lost) != len(removed):
            reasons.append(f"{len(lost) - len(removed)} indexed input(s) are unreadable or excluded")
        changes = {"added": added, "modified": modified, "removed": removed}
    return {
        "schema_version": SCHEMA, "command": "inventory",
        "scope": {"exclude": sorted(excludes), "defaults": sorted(EXCLUDED_DIRS), "own": list(OWN)},
        "inputs": dict(sorted(inputs.items())),
        "baseline": {"status": baseline["status"], "index": index_rel, "input_count": len(baseline["inputs"])},
        "changes": changes, "recheck_all": bool(reasons), "recheck_reasons": reasons,
        "excluded": sorted(excluded, key=lambda item: item["path"]),
        "unreadable": sorted(unreadable, key=lambda item: item["path"]),
    }
def check_path(root: Path, raw, err, where: str, *, file_needed: bool = False) -> str | None:
    if not isinstance(raw, str):
        err("path-invalid", where, "path must be a string")
        return None
    try:
        path_rel = rel(raw)
    except ValueError as exc:
        err("path-invalid", where, str(exc))
        return None
    target = root / path_rel
    if not inside(root, target):
        err("path-outside-root", path_rel, f"{where} resolves outside the project")
        return None
    if not target.exists():
        err("path-missing", path_rel, f"{where} does not exist")
        return None
    if file_needed and not target.is_file():
        err("path-not-file", path_rel, f"{where} must be a file")
        return None
    return path_rel
def parse_map(text: str) -> tuple[dict[str, dict[str, str]], list[tuple[str, int, str]]]:
    errors, features = [], {}
    title, current, block, block_line = False, None, [], 0
    def flush() -> None:
        nonlocal current
        if current is None:
            return
        rows = [(offset, line) for offset, line in enumerate(block) if line.strip()]
        values = {}
        if len(rows) != 3:
            errors.append(("map-fields", block_line, f"{current}: need 3 fields"))
        for offset, line in rows:
            match = FIELD.match(line.strip())
            if not match:
                errors.append(("map-content", block_line + offset, f"{current}: unexpected"))
                continue
            key, value = match.group(1), match.group(2).strip()
            if not value:
                errors.append(("map-field-empty", block_line + offset, f"{current}: {key} empty"))
            values[key] = value
        if list(values) != ["feature", "reach", "proof"]:
            errors.append(("map-field-order", block_line, f"{current}: field order"))
        if current in features:
            errors.append(("duplicate-feature-id", block_line, f"{current}: duplicate"))
        else:
            features[current] = {key: values.get(key, "") for key in ("feature", "reach", "proof")}
        current = None
        block.clear()
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if line.startswith("## "):
            flush()
            name = line[3:].strip()
            if not title:
                errors.append(("map-order", number, "feature before title"))
            if FEATURE_ID.fullmatch(name):
                current, block_line = name, number + 1
            else:
                errors.append(("map-feature-id", number, f"bad heading {name!r}"))
        elif line.startswith("# "):
            flush()
            if title:
                errors.append(("map-title-duplicate", number, "multiple titles"))
            title = True
        elif line.startswith("#"):
            errors.append(("map-content", number, "heading"))
        elif current is not None:
            block.append(raw)
        elif line:
            errors.append(("map-content", number, "outside feature"))
    flush()
    if not title:
        errors.append(("map-title-missing", 1, "missing title"))
    return features, errors
def validate_maps(root: Path, feature_maps: dict[str, str], err, counts: dict) -> None:
    maps_dir = root / MAPS
    discovered = []
    if maps_dir.is_dir():
        for path in sorted(maps_dir.glob("*.md")):
            if inside(root, path):
                discovered.append(path.relative_to(root).as_posix())
            else:
                err("path-outside-root", MAPS, "map resolves outside the project")
    elif maps_dir.exists():
        err("maps-dir-invalid", MAPS, "maps path is not a directory")
    referenced, parsed = set(feature_maps.values()), {}
    for map_rel in sorted(set(discovered) | referenced):
        path = root / map_rel
        if not inside(root, path) or not path.is_file():
            continue
        try:
            features, errors = parse_map(path.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeError) as exc:
            err("map-unreadable", map_rel, str(exc))
            continue
        parsed[map_rel] = features
        counts["maps"] += 1
        for code, line, message in errors:
            err(code, map_rel, f"line {line}: {message}")
    for map_rel in discovered:
        if map_rel not in referenced:
            err("map-not-indexed", map_rel, "map has no index feature")
    owner = {}
    for map_rel, features in sorted(parsed.items()):
        for feature_id in features:
            owner.setdefault(feature_id, map_rel)
            if owner[feature_id] != map_rel:
                err("duplicate-feature-id", map_rel, f"{feature_id} also appears in {owner[feature_id]}")
            if feature_id not in feature_maps:
                err("map-feature-not-indexed", map_rel, f"{feature_id} has no index entry")
    for feature_id, map_rel in feature_maps.items():
        if map_rel in parsed and feature_id not in parsed[map_rel]:
            err("feature-not-in-map", map_rel, f"{feature_id} is not defined here")
def validate_index(root: Path, index_rel: str, data: dict, err, counts: dict) -> None:
    for key, kind in {
        "scope": dict, "inputs": dict, "used_feature_ids": list, "features": dict,
        "checkers": dict, "artifacts": dict,
    }.items():
        if not isinstance(data.get(key), kind):
            err("index-field-type", index_rel, f"{key} missing or mistyped")
    used = data.get("used_feature_ids") if isinstance(data.get("used_feature_ids"), list) else []
    if any(not isinstance(item, str) for item in used) or len(set(used)) != len(used):
        err("duplicate-id", index_rel, "used_feature_ids must be unique strings")
    excludes = data["scope"].get("exclude") if isinstance(data.get("scope"), dict) else None
    if isinstance(data.get("scope"), dict) and "exclude" not in data["scope"]:
        err("index-field-type", index_rel, "scope.exclude is required")
    if not isinstance(excludes, list):
        err("index-field-type", index_rel, "scope.exclude must be a list")
    for item in excludes if isinstance(excludes, list) else []:
        try:
            rel(item)
        except ValueError as exc:
            err("path-invalid", index_rel, f"scope.exclude: {exc}")
    for key in ("inputs", "artifacts"):
        entries = data.get(key) if isinstance(data.get(key), dict) else {}
        for path, digest in entries.items():
            if not isinstance(digest, str) or not HASH.fullmatch(digest):
                err("hash-invalid", index_rel, f"{key}.{path}")
            if safe_rel(path) is None:
                err("path-invalid", index_rel, f"{key}.{path}")
    if isinstance(data.get("artifacts"), dict) and index_rel in data["artifacts"]:
        err("artifact-index-self", index_rel, "artifacts must not include the index")
    features = data.get("features") if isinstance(data.get("features"), dict) else {}
    checkers = data.get("checkers") if isinstance(data.get("checkers"), dict) else {}
    counts["features"], counts["checkers"] = len(features), len(checkers)
    feature_links, feature_maps, checker_links = {}, {}, {}
    for feature_id, entry in sorted(features.items()):
        if not FEATURE_ID.fullmatch(feature_id) or feature_id not in used:
            err("feature-id-unrecorded", index_rel, f"{feature_id} must be a valid used_feature_ids entry")
        if not isinstance(entry, dict):
            err("feature-invalid", index_rel, f"features.{feature_id} must be an object")
            continue
        map_rel = check_path(root, entry.get("map"), err, f"features.{feature_id}.map", file_needed=True)
        if map_rel:
            feature_maps[feature_id] = map_rel
        sources = entry.get("sources")
        if not isinstance(sources, list) or any(not isinstance(item, str) for item in sources):
            err("feature-invalid", index_rel, f"features.{feature_id}.sources must be a string list")
        else:
            for source in sources:
                check_path(root, source, err, f"features.{feature_id}.sources")
        links = entry.get("checkers")
        if not isinstance(links, list) or any(not isinstance(item, str) for item in links):
            err("feature-invalid", index_rel, f"features.{feature_id}.checkers must be a string list")
        else:
            feature_links[feature_id] = set(links)
    for checker_id in sorted(checkers):
        try:
            checker_links[checker_id] = set(checker_config(root, data, checker_id)["features"])
        except ValueError as exc:
            err("checker-invalid", index_rel, str(exc))
    pairs = {(fid, cid) for fid, links in feature_links.items() for cid in links}
    pairs |= {(fid, cid) for cid, links in checker_links.items() for fid in links}
    for feature_id, checker_id in sorted(pairs):
        if checker_id not in checkers:
            err("feature-checker-unknown", index_rel, f"{feature_id} references unknown {checker_id}")
        elif feature_id not in features:
            err("checker-feature-unknown", index_rel, f"{checker_id} references unknown {feature_id}")
        elif checker_id not in feature_links.get(feature_id, set()) or feature_id not in checker_links.get(checker_id, set()):
            err("feature-checker-mismatch", index_rel, f"{feature_id} and {checker_id} disagree")
    validate_maps(root, feature_maps, err, counts)
def validate_skill(root: Path, skill_rel: str, yaml_module, err) -> bool:
    def fail(code: str, message: str) -> bool:
        err(code, skill_rel, message)
        return False
    try:
        path = root / rel(skill_rel)
    except ValueError as exc:
        return fail("path-invalid", str(exc))
    if not inside(root, path):
        return fail("path-outside-root", "skill resolves outside the project")
    if not path.is_file():
        return fail("skill-unreadable" if path.exists() else "skill-missing", "skill is missing or unreadable")
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except (OSError, UnicodeError) as exc:
        return fail("skill-unreadable", str(exc))
    if not lines or lines[0].strip() != "---":
        return fail("skill-frontmatter-missing", "file must start with frontmatter")
    end = next((index for index in range(1, len(lines)) if lines[index].strip() == "---"), None)
    if end is None:
        return fail("skill-frontmatter-unclosed", "frontmatter has no closing ---")
    try:
        data = yaml_module.safe_load("\n".join(lines[1:end])) or {}
    except Exception as exc:
        return fail("skill-frontmatter-invalid", f"YAML could not be parsed: {exc}")
    if not isinstance(data, dict):
        return fail("skill-frontmatter-invalid", "frontmatter must be a mapping")
    valid = True
    for key in ("name", "description"):
        if not isinstance(data.get(key), str) or not data[key].strip():
            err("skill-frontmatter-field", skill_rel, f"{key} must be a non-empty string")
            valid = False
    return valid
def validate_project(root: Path, index_rel: str, skill_rel: str, yaml_module) -> dict:
    errors = []
    def err(code: str, path: str, message: str) -> None:
        errors.append({"code": code, "path": path, "message": message})
    data = None
    path = root / index_rel
    if not path.exists():
        err("index-missing", index_rel, "index does not exist")
    elif not path.is_file() or not inside(root, path):
        err("index-unreadable", index_rel, "index is not a readable project file")
    else:
        try:
            data = read_json(path)
        except (OSError, UnicodeError, ValueError) as exc:
            err("index-invalid-json", index_rel, str(exc))
    counts = {"maps": 0, "features": 0, "checkers": 0}
    if isinstance(data, dict):
        version = data.get("schema_version")
        if isinstance(version, bool) or not isinstance(version, int):
            err("schema-version-invalid", index_rel, "schema_version must be an integer")
        elif version != SCHEMA:
            err("schema-version-unsupported", index_rel, f"schema_version {version} is not supported")
        else:
            validate_index(root, index_rel, data, err, counts)
    elif not errors:
        err("index-schema", index_rel, "index must be a JSON object")
    skill_ok = validate_skill(root, skill_rel, yaml_module, err)
    return {
        "schema_version": SCHEMA, "command": "validate", "index": index_rel, "skill": skill_rel,
        "valid": not errors,
        "violations": sorted(errors, key=lambda item: (item["path"], item["code"], item["message"])),
        "checked": {"maps": counts["maps"], "features": counts["features"], "checkers": counts["checkers"], "skill_frontmatter": skill_ok},
    }
def load_run_index(root: Path, index_rel: str) -> dict:
    path = root / index_rel
    if not path.is_file() or not inside(root, path):
        raise ValueError(f"index not found as a project file: {index_rel}")
    try:
        data = read_json(path)
    except (OSError, UnicodeError, ValueError) as exc:
        raise ValueError(f"index unreadable: {exc}") from exc
    version = data.get("schema_version") if isinstance(data, dict) else None
    if isinstance(version, bool) or not isinstance(version, int) or version != SCHEMA:
        raise ValueError(f"index schema_version {version!r} is not supported")
    if not isinstance(data.get("features"), dict) or not isinstance(data.get("checkers"), dict):
        raise ValueError("index features and checkers must be objects")
    return data
def checker_config(root: Path, data: dict, checker_id: str) -> dict:
    if not CHECKER_ID.fullmatch(checker_id):
        raise ValueError(f"invalid checker ID: {checker_id!r}")
    checkers = data.get("checkers") if isinstance(data.get("checkers"), dict) else {}
    features = data.get("features") if isinstance(data.get("features"), dict) else {}
    entry = checkers.get(checker_id)
    if not isinstance(entry, dict):
        raise ValueError(f"checker {checker_id} is not defined")
    declared = entry.get("features")
    if not isinstance(declared, list) or not declared or any(
        not isinstance(item, str) or item not in features for item in declared
    ) or len(set(declared)) != len(declared):
        raise ValueError(f"checker {checker_id} has no valid feature list")
    try:
        path_rel = rel(entry.get("path"))
    except ValueError as exc:
        raise ValueError(f"checker {checker_id} path is invalid: {exc}") from exc
    target = root / path_rel
    if not inside(root, target) or not target.is_file():
        raise ValueError(f"checker {checker_id} path is not a project file")
    command = entry.get("command")
    if not isinstance(command, list) or not command or any(not isinstance(arg, str) or not arg for arg in command):
        raise ValueError(f"checker {checker_id} command must be a string array")
    if not any(safe_rel(arg) == path_rel for arg in command):
        raise ValueError(f"checker {checker_id} command must include its path")
    timeout = entry.get("timeout_seconds")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError(f"checker {checker_id} timeout_seconds must be positive")
    env = entry.get("requires_env")
    if not isinstance(env, list) or any(not isinstance(name, str) or not ENV_NAME.fullmatch(name) for name in env):
        raise ValueError(f"checker {checker_id} requires_env must name variables")
    return {"features": list(declared), "command": list(command), "timeout": float(timeout), "env": list(env)}
def kill_group(process: subprocess.Popen) -> None:
    if os.name == "posix":
        try:
            os.killpg(process.pid, signal.SIGKILL)
            return
        except (ProcessLookupError, PermissionError, OSError):
            pass
    try:
        process.kill()
    except OSError:
        pass
def execute(command: list[str], cwd: Path, timeout: float) -> dict:
    try:
        process = subprocess.Popen(
            command, cwd=str(cwd), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=os.environ.copy(), start_new_session=True,
        )
    except OSError as exc:
        return {"launched": False, "error": f"{type(exc).__name__}: {exc}"}
    buffers = {process.stdout: bytearray(), process.stderr: bytearray()}
    truncated = {process.stdout: False, process.stderr: False}
    selector, active = selectors.DefaultSelector(), set(buffers)
    for stream in buffers:
        os.set_blocking(stream.fileno(), False)
        selector.register(stream, selectors.EVENT_READ)
    started, timed_out, exited_at, drain_deadline = time.monotonic(), False, None, None
    try:
        while True:
            now = time.monotonic()
            if not timed_out and now - started >= timeout:
                timed_out, drain_deadline = True, now + 1.0
                kill_group(process)
            if timed_out and now >= drain_deadline:
                break
            if not active:
                time.sleep(0.02)
            for key, _ in selector.select(0.05) if active else []:
                stream = key.fileobj
                try:
                    chunk = os.read(stream.fileno(), CHUNK)
                except BlockingIOError:
                    continue
                except OSError:
                    chunk = b""
                if not chunk:
                    try:
                        selector.unregister(stream)
                    except (KeyError, ValueError):
                        pass
                    active.discard(stream)
                    continue
                room = CAPTURE - len(buffers[stream])
                buffers[stream].extend(chunk[: max(room, 0)])
                truncated[stream] |= len(chunk) > max(room, 0)
            if process.poll() is not None:
                exited_at = exited_at or now
                if not active or now - exited_at > 0.3:
                    break
    finally:
        kill_group(process)
        try:
            process.wait(2.0)
        except subprocess.TimeoutExpired:
            process.kill()
            try:
                process.wait(2.0)
            except subprocess.TimeoutExpired:
                pass
        for stream in buffers:
            stream.close()
        selector.close()
    return {
        "launched": True, "returncode": process.returncode,
        "stdout": bytes(buffers[process.stdout]), "stderr": bytes(buffers[process.stderr]),
        "timed_out": timed_out, "stdout_truncated": truncated[process.stdout],
    }
def parse_payload(text: str, exit_code: int, features: list[str]) -> tuple[str, list[dict], str]:
    try:
        payload = json.loads(text.lstrip("\ufeff"), object_pairs_hook=unique_object)
    except json.JSONDecodeError as exc:
        raise ValueError(f"stdout is not JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError("stdout must be one JSON object")
    status, raw_checks = payload.get("status"), payload.get("checks")
    if status not in ("PASS", "FAIL", "UNVERIFIED"):
        raise ValueError("status must be PASS, FAIL, or UNVERIFIED")
    if not isinstance(raw_checks, list):
        raise ValueError("checks must be a list")
    checks = []
    for item in raw_checks:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("feature"), str)
            or item["feature"] not in features
            or not isinstance(item.get("name"), str)
            or not item["name"].strip()
            or "passed" not in item
            or "expected" not in item
            or "actual" not in item
            or not (item["passed"] is None or isinstance(item["passed"], bool))
        ):
            raise ValueError("each check needs feature, name, expected, actual, and passed true/false/null")
        checks.append({key: item[key] for key in ("feature", "name", "passed", "expected", "actual") if key in item})
    reason = payload.get("reason")
    if reason is not None and not isinstance(reason, str):
        raise ValueError("reason must be a string")
    if status == "PASS":
        if exit_code != 0 or not checks or any(check["passed"] is not True for check in checks):
            raise ValueError("PASS needs exit 0 and only true assertions")
        if set(features) - {check["feature"] for check in checks}:
            raise ValueError("PASS does not cover every declared feature")
    elif status == "FAIL":
        if exit_code != 1 or not any(check["passed"] is False for check in checks):
            raise ValueError("FAIL needs exit 1 and a false assertion")
    elif exit_code != 2 or not (isinstance(reason, str) and reason.strip()):
        raise ValueError("UNVERIFIED needs exit 2 and a reason")
    return status, checks, (reason or "").strip() or status
def redact(value, secrets: list[tuple[str, str]]):
    if isinstance(value, str):
        for name, secret in sorted(secrets, key=lambda pair: len(pair[1]), reverse=True):
            if secret:
                value = value.replace(secret, f"[REDACTED:{name}]")
        return value
    if isinstance(value, list):
        return [redact(item, secrets) for item in value]
    if isinstance(value, dict):
        return {redact(key, secrets): redact(item, secrets) for key, item in value.items()}
    return value
def run_checker(root: Path, index_rel: str, checker_id: str, authorized: bool) -> tuple[int, dict]:
    result = {
        "schema_version": SCHEMA, "command": "run", "status": "UNVERIFIED", "checker": checker_id,
        "features": [], "command_args": [], "cwd": str(root), "executed": False, "exit_code": None,
        "timed_out": False, "duration_seconds": 0.0, "reason": "", "checks": [],
        "stderr": "", "stdout_truncated": False,
    }
    try:
        config = checker_config(root, load_run_index(root, index_rel), checker_id)
    except ValueError as exc:
        result["reason"] = str(exc)
        return 2, result
    secrets = [(name, os.environ.get(name, "")) for name in config["env"]]
    result["features"], result["command_args"] = config["features"], redact(config["command"], secrets)
    blockers = []
    if not authorized:
        blockers.append("execution is not authorized; pass --authorized")
    missing = [name for name in config["env"] if not os.environ.get(name)]
    if missing:
        blockers.append("missing required environment variables: " + ", ".join(sorted(missing)))
    if os.name == "nt":
        blockers.append("safe process-group termination is not supported on Windows")
    if blockers:
        result["reason"] = "; ".join(blockers)
        return 2, result
    started = time.monotonic()
    execution = execute(config["command"], root, config["timeout"])
    stdout = execution.get("stdout", b"").decode("utf-8", errors="replace")
    stderr = execution.get("stderr", b"").decode("utf-8", errors="replace")
    result.update(
        executed=execution["launched"], exit_code=execution.get("returncode"),
        timed_out=execution.get("timed_out", False), stderr=redact(stderr, secrets),
        stdout_truncated=execution.get("stdout_truncated", False),
        duration_seconds=round(time.monotonic() - started, 3),
    )
    if not execution["launched"]:
        result["reason"] = redact(f"checker could not start: {execution['error']}", secrets)
        return 2, result
    if execution["timed_out"]:
        result["reason"] = f"checker exceeded its {config['timeout']:g}s execution budget"
    elif execution["stdout_truncated"]:
        result["reason"] = "checker result exceeded the output capture limit"
    elif execution["returncode"] not in (0, 1, 2):
        result["reason"] = f"unexpected checker exit code {execution['returncode']}"
    else:
        try:
            status, checks, reason = parse_payload(stdout, execution["returncode"], config["features"])
        except (ValueError, json.JSONDecodeError) as exc:
            result["reason"] = redact(f"invalid checker result: {exc}", secrets)
        else:
            result.update(status=status, checks=redact(checks, secrets), reason=redact(reason, secrets))
            return {"PASS": 0, "FAIL": 1, "UNVERIFIED": 2}[status], result
    if stdout.strip():
        result["stdout_excerpt"] = redact(stdout[:4000], secrets)
    return 2, result
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="runtime_check.py")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("inventory", "validate", "run"):
        command = sub.add_parser(name)
        command.add_argument("--root", default=".")
        command.add_argument("--index", default=INDEX)
        if name == "inventory":
            command.add_argument("--exclude", action="append", default=[])
        elif name == "validate":
            command.add_argument("--skill", default=SKILL)
        else:
            command.add_argument("--checker", required=True)
            command.add_argument("--authorized", action="store_true")
    return parser
def load_yaml():
    try:
        import yaml
    except ImportError as exc:
        raise RuntimeError(
            "validate requires PyYAML>=6,<7 for SKILL.md frontmatter; "
            "install it with: pip install 'PyYAML>=6,<7'"
        ) from exc
    if not str(getattr(yaml, "__version__", "")).startswith("6."):
        raise RuntimeError("validate requires PyYAML>=6,<7")
    return yaml
def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2
    try:
        root = Path(args.root).expanduser().resolve(strict=True)
        if not root.is_dir():
            raise ValueError("project root is not a directory")
        index_rel = rel(args.index)
        if args.command == "inventory":
            emit(inventory(root, index_rel, sorted({rel(item) for item in args.exclude})))
            return 0
        if args.command == "validate":
            payload = validate_project(root, index_rel, rel(args.skill), load_yaml())
            emit(payload)
            return 0 if payload["valid"] else 1
        code, result = run_checker(root, index_rel, args.checker, args.authorized)
        emit(result)
        return code
    except Exception as exc:
        emit({"schema_version": SCHEMA, "status": "UNVERIFIED", "error": f"{type(exc).__name__}: {exc}"})
        return 2

if __name__ == "__main__":
    sys.exit(main())
