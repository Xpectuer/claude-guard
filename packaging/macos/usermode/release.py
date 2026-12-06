#!/usr/bin/env python3
"""Build, verify or notarize the independent macOS user-mode installer."""

import argparse
import base64
import hashlib
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import shutil
import stat
import subprocess
import tempfile
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ASSETS = ROOT / "packaging/assets-manifest.json"
PKG_METADATA = HERE.parent / "verify-pkg.py"
APP_PATH = Path("Applications/Claude Guard.app")
RECEIPT = "com.claudeguard.pkg.usermode"
BUNDLE_ID = "com.team.claude-guard"
COMPONENT = "ClaudeGuardUserMode.pkg"
FORMAL = "release-trust-root,release-channel"
PROGRAMS = {
    "claude-guard-ui": "menu bar app",
    "user-connect": "managed entry runner",
    "mihomo": "private CONNECT relay",
}
MIHOMO_VERSION = "v1.19.34"
MIHOMO_SOURCE = "0455d0d28c4526937380505153e65a843d8612e8"
MIHOMO_LICENSE = "Mihomo-LICENSE.txt"
MIHOMO_LICENSE_SHA256 = "3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986"
RESOURCES = ("ClaudeGuard.icns", "asset-sources.json", "build-manifest.json", MIHOMO_LICENSE)
ARCHES = {"arm64": ("aarch64-apple-darwin", "darwin-arm64"), "x86_64": ("x86_64-apple-darwin", "darwin-amd64")}
BAD_TOKEN = re.compile(
    r"qa[-_](?:baseline|stimulus|launch[-_]deadline)|DeadlineBarrier|Reproduce dc372786 revocation"
)
UI_FRONTEND = ROOT / "apps/desktop/frontend-usermode"
UI_INSPECTION_SCHEMA = "CLAUDE_GUARD_EMBEDDED_FRONTEND_V1"


def run(*command, env=None, capture=False, check=True):
    return subprocess.run(
        command, cwd=ROOT, env=env, check=check, text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
    )


def out(*command):
    return run(*command, capture=True).stdout.strip()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def save(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def verify_signature(path, team, bundle=False):
    req = (
        f'=anchor apple generic and certificate leaf[subject.OU] = "{team}" and '
        "certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
    )
    opts = ["--deep"] if bundle else []
    if bundle:
        req += f' and identifier "{BUNDLE_ID}"'
    run("/usr/bin/codesign", "--verify", "--strict", *opts, "-R", req, path)


def sign(path, identity, team, bundle=False):
    run("/usr/bin/codesign", "--force", "--options", "runtime", "--timestamp", "--sign", identity, path)
    verify_signature(path, team, bundle)


def reject_qa(path, check_symbols):
    help_text = out(path, "--help")
    for expected in ("--launch-cli", "--launch-chrome", "--teamkey"):
        require(expected in help_text, f"{path}: missing managed option {expected}")
    require(not BAD_TOKEN.search(help_text), f"{path}: QA option in help")
    for flag in ("--qa-baseline", "--qa-stimulus", "--qa-launch-deadline"):
        result = run(path, flag, capture=True, check=False)
        require(
            result.returncode == 2 and f"unexpected argument '{flag}'" in result.stderr,
            f"{path}: clap did not reject {flag} as unknown",
        )
    scan = out("/usr/bin/strings", "-a", path)
    require(not BAD_TOKEN.search(scan), f"{path}: QA strings present")
    symbols = out("/usr/bin/nm", path)
    require(not BAD_TOKEN.search(symbols), f"{path}: QA symbols present")
    if check_symbols:
        require("launch" in symbols, f"{path}: unstripped launch symbols missing")
    return {"strings": "checked", "nm_lines": len(symbols.splitlines())}


class FrontendHTML(HTMLParser):
    """Compare HTML after Tauri serializes its DOM during code generation."""

    def __init__(self, data):
        super().__init__(convert_charrefs=True)
        self.tokens = []
        self.feed(data.decode("utf-8"))
        self.close()

    def handle_decl(self, decl):
        self.tokens.append(("declaration", decl.lower()))

    def handle_starttag(self, tag, attrs):
        attrs = tuple(sorted((key, value if value is not None else "") for key, value in attrs))
        self.tokens.append(("open", tag, attrs))

    def handle_endtag(self, tag):
        self.tokens.append(("close", tag))

    def handle_data(self, data):
        if data.strip():
            self.tokens.append(("text", data))


def check_embedded_frontend(files):
    expected = {"/" + item.relative_to(UI_FRONTEND).as_posix(): item.read_bytes()
                for item in UI_FRONTEND.rglob("*") if item.is_file()}
    require(set(files) == set(expected), "wrong set of embedded user-mode frontend assets")
    digests = {}
    for name, source in expected.items():
        embedded = base64.b64decode(files[name], validate=True)
        same = (FrontendHTML(embedded).tokens == FrontendHTML(source).tokens
                if name.endswith(".html") else embedded == source)
        require(same, f"wrong embedded user-mode frontend asset: {name}")
        digests[name] = hashlib.sha256(embedded).hexdigest()
    return digests


def check_ui(path):
    markers = ("perform_launch_isolated_chrome", "launch_isolated_chrome_managed_gated",
               "get_entry_status", "open_claude", "Claude Desktop")
    content = out("/usr/bin/nm", path) + out("/usr/bin/strings", "-a", path)
    for marker in markers:
        require(marker not in content, f"{path}: legacy UI path present: {marker}")
    require(UI_INSPECTION_SCHEMA in content, f"{path}: missing frontend inspection command")
    inspected = subprocess.run([path, "--print-embedded-frontend"], cwd=ROOT,
                               check=True, timeout=10, capture_output=True, text=True)
    schema, _, files = inspected.stdout.partition("\n")
    require(schema == UI_INSPECTION_SCHEMA, f"{path}: unexpected frontend inspection format")
    return check_embedded_frontend(json.loads(files))


def assert_feature_graph(env, target, features):
    graph = run("cargo", "tree", "--locked", "--target", target, "-e", "features",
                "--format", "{p} [{f}]", "-p", "guard-service", "--features", features,
                env=env, capture=True).stdout
    root_features = graph.splitlines()[0].rsplit("[", 1)[-1].rstrip("]").split(",")
    require(set(root_features) == {"default", *features.split(",")},
            f"unexpected guard-service feature graph: {root_features}")
    return graph


def check_builds(args):
    """L1 and L2 checks in separate build directories; no installer or GUI."""
    arch = platform.machine()
    require(platform.system() == "Darwin" and arch in ARCHES, "native macOS build required")
    target = ARCHES[arch][0]
    require(re.fullmatch(r"[A-Z0-9]{10}", args.team), "invalid release signing team")
    require(os.environ.get("CLAUDE_GUARD_ADMIN_PUBKEY_B64"), "release trust root required")
    require(not out("git", "status", "--porcelain"), "check requires a frozen clean checkout")
    source = out("git", "rev-parse", "HEAD")
    base = ["--locked", "--release", "--target", target, "-p", "guard-service", "--bin", "user-connect"]
    stimulus = "release-trust-root,qa-stimulus"
    history = "release-trust-root,qa-baseline"
    records = {
        "source": source,
        "cargo_lock_sha256": sha(ROOT / "Cargo.lock"),
        "rustc": out("rustc", "-Vv"),
        "commands": [],
    }
    with tempfile.TemporaryDirectory(prefix="cg-usermode-gates-") as work:
        def environment(label):
            return dict(os.environ, CARGO_TARGET_DIR=str(Path(work) / label),
                        CLAUDE_GUARD_DEVELOPER_TEAM_ID=args.team)

        def cargo(verb, features, env, *extra, capture=False, check=True):
            command = ["cargo", verb, *base, "--features", features, *extra]
            records["commands"].append(command)
            return run(*command, env=env, capture=capture, check=check)

        def binary(env):
            return Path(env["CARGO_TARGET_DIR"]) / target / "release/user-connect"

        official_env = environment("official")
        records["formal_features"] = assert_feature_graph(official_env, target, FORMAL)
        cargo("build", FORMAL, official_env)
        official = binary(official_env)
        records["formal_scan"] = reject_qa(official, True)
        records["formal_sha256"] = sha(official)
        for forbidden in ("qa-baseline", "qa-stimulus"):
            mixed = cargo("check", f"{FORMAL},{forbidden}", environment(f"reject-{forbidden}"),
                          capture=True, check=False)
            require(mixed.returncode != 0 and "release-channel cannot be combined with QA features" in mixed.stderr,
                    f"expected compile-time rejection for {forbidden}")

        history_env = environment("historical-600s")
        records["historical_features"] = assert_feature_graph(history_env, target, history)
        cargo("build", history, history_env)
        prior = binary(history_env)
        require("--qa-baseline" in out(prior, "--help"), "historical baseline option absent")
        require("qa_stimulus" not in out("/usr/bin/nm", prior), "stimulus in historical executable")
        cargo("test", history, history_env, "status::tests::revocation_contract", "--", "--exact")
        records["historical_sha256"] = sha(prior)

        stimulus_env = environment("stimulus")
        records["stimulus_features"] = assert_feature_graph(stimulus_env, target, stimulus)
        cargo("build", stimulus, stimulus_env)
        fresh = binary(stimulus_env)
        baseline = run(fresh, "--qa-baseline", capture=True, check=False)
        require(baseline.returncode == 2 and "unexpected argument '--qa-baseline'" in baseline.stderr,
                "stimulus build accepted the historical baseline")
        fixture = "runtime::qa::qa_launch_deadline_adapter_fixture"
        result = cargo("test", stimulus, stimulus_env, "--no-run", "--message-format=json", capture=True)
        messages = [json.loads(line) for line in result.stdout.splitlines()]
        tests = [Path(row["executable"]) for row in messages if row.get("reason") == "compiler-artifact"
                 and row.get("executable") and row.get("profile", {}).get("test")]
        require(len(tests) == 1 and fixture + ": test" in out(tests[0], "--list"),
                "stimulus deadline fixture absent")
        records["stimulus_fixture_sha256"] = sha(tests[0])
        records["stimulus_cli_sha256"] = sha(fresh)
        fixture_output = out(tests[0], fixture, "--exact", "--nocapture")
        require("same_generation=true" in fixture_output, "missing shared gate fixture output")
        records["stimulus_fixture_output"] = fixture_output
        records["shared_source_sha256"] = {
            name: sha(ROOT / "crates/guard-service/src/bin/user-connect" / name)
            for name in ("cli.rs", "runtime.rs", "gateway.rs", "status.rs", "audit.rs")
        }
    require(out("git", "rev-parse", "HEAD") == source and not out("git", "status", "--porcelain"),
            "source changed during build checks")
    print(json.dumps(records, indent=2))


def build_inputs(stage, target):
    verifier = ROOT / "packaging/scripts/verify-assets-manifest.py"
    return json.loads(out("python3", verifier, "--stage-dir", stage, "--target", target,
                          "--manifest", ASSETS, "--mihomo-only", "--print-pins"))


def asset_sources(target):
    specs = read(ASSETS)["mihomo"]
    require(specs["version"] == MIHOMO_VERSION, "pinned mihomo version and corresponding source differ")
    return {"mihomo": {
        "release": specs["release_url"],
        "version": specs["version"],
        "source": f"https://github.com/MetaCubeX/mihomo/tree/{MIHOMO_SOURCE}",
        "license": f"https://github.com/MetaCubeX/mihomo/blob/{MIHOMO_SOURCE}/LICENSE",
        "bundled_license": MIHOMO_LICENSE,
        "license_sha256": MIHOMO_LICENSE_SHA256,
        "pinned_binary_sha256": specs["targets"][target]["binary_sha256"],
    }}


def stage_asset(src, dst, expected):
    shutil.copyfile(src, dst)
    require(sha(dst) == expected, f"pinned asset changed during copy: {dst.name}")
    dst.chmod(0o755 if dst.name == "mihomo" else 0o644)


def adhoc(path):
    run("/usr/bin/codesign", "--force", "--sign", "-", path)
    run("/usr/bin/codesign", "--verify", "--strict", path)


def cdhash(path):
    result = run("/usr/bin/codesign", "-dv", "--verbose=4", path, capture=True)
    match = re.search(r"^CDHash=([0-9a-f]{40})$", result.stderr, re.M)
    require(match is not None and "Signature=adhoc" in result.stderr, "expected ad-hoc arm64 code")
    return match[1]


def build(args):
    require(platform.system() == "Darwin" and platform.machine() == args.arch,
            "build and static runtime checks require the requested native macOS architecture")
    beta = args.command == "build-internal-beta"
    if not beta:
        require(re.fullmatch(r"[A-Z0-9]{10}", args.team), "expected Developer ID team identifier")
    features = FORMAL + ",internal-beta" if beta else FORMAL
    require(re.fullmatch(r"[1-9][0-9]{0,8}", args.build_number), "expected numeric CFBundleVersion")
    require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", args.version)
            and tuple(map(int, args.version.split("."))) > (0, 1, 0), "version must advance legacy 0.1.0")
    require(not out("git", "status", "--porcelain"), "build requires a clean frozen checkout")
    require(args.output.is_absolute(), "provide an absolute new output directory")
    require(not args.output.resolve().is_relative_to(ROOT), "output must be outside the checkout")
    require(not args.output.exists(), "output directory already exists")
    source = out("git", "rev-parse", "HEAD")
    rust_target, asset_target = ARCHES[args.arch]
    pins = build_inputs(args.stage.resolve(), asset_target)
    sources = asset_sources(asset_target)
    license_input = args.stage.resolve() / MIHOMO_LICENSE
    require(license_input.is_file() and not license_input.is_symlink()
            and sha(license_input) == MIHOMO_LICENSE_SHA256, "missing or changed pinned mihomo license")
    env = dict(os.environ, CLAUDE_GUARD_DEVELOPER_TEAM_ID=args.team)
    build_key = "CLAUDE_GUARD_ADMIN_PUBKEY_B64"
    require(bool(env.get(build_key)), f"{build_key} must supply the release trust root")
    for variable in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "TAURI_CONFIG", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"):
        require(not env.get(variable), f"unexpected build override {variable}")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="cg-usermode-", dir=args.output.parent) as tmp:
        work = Path(tmp)
        result = work / "output"
        result.mkdir()
        target = work / "cargo"
        env["CARGO_TARGET_DIR"] = str(target)
        core = ["cargo", "build", "--locked", "--release", "--target", rust_target]
        ui_cmd = [*core, "-p", "claude-guard-ui", "--bin", "claude-guard-ui", "--features", "internal-beta" if beta else "usermode-edition"]
        connect_cmd = [*core, "-p", "guard-service", "--bin", "user-connect", "--features", features]
        run(*ui_cmd, env=env)
        run(*connect_cmd, env=env)
        feature_graph = assert_feature_graph(env, rust_target, features)
        (result / "features.txt").write_text(feature_graph, encoding="utf-8")
        require(not BAD_TOKEN.search(feature_graph), "QA feature in the official feature graph")
        payload = work / "payload"
        app = payload / APP_PATH
        commands = app / "Contents/MacOS"
        resources = app / "Contents/Resources"
        commands.mkdir(parents=True)
        resources.mkdir()
        compiled = target / rust_target / "release"
        symbols = result / "user-connect.unstripped"
        shutil.copyfile(compiled / "user-connect", symbols)
        symbols.chmod(0o755)
        unstripped_check = reject_qa(symbols, True)
        embedded_frontend = check_ui(compiled / "claude-guard-ui")
        for name in ("claude-guard-ui", "user-connect"):
            shutil.copyfile(compiled / name, commands / name)
            (commands / name).chmod(0o755)
            run("/usr/bin/strip", "-S", "-x", commands / name)
        stage_asset(pins["mihomo_binary_path"], commands / "mihomo", pins["mihomo_sha256"])
        stage_asset(license_input, resources / MIHOMO_LICENSE, MIHOMO_LICENSE_SHA256)
        save(resources / "asset-sources.json", sources)
        run("/usr/bin/sips", "-s", "format", "icns",
            ROOT / "apps/desktop/src-tauri/icons/icon.png", "--out", resources / "ClaudeGuard.icns")
        for name in ("user-connect", "mihomo"):
            if beta:
                adhoc(commands / name)
            else:
                sign(commands / name, args.application_identity, args.team)
        manifest = {
            "schema": 1, "source_commit": source,
            "build_number": args.build_number, "version": args.version,
            "arch": args.arch, "developer_team": args.team, "features": features.split(","),
            "cargo_lock_sha256": sha(ROOT / "Cargo.lock"),
            "rustc": out("rustc", "-Vv"), "cargo": out("cargo", "-V"),
            "apple_clang": out("/usr/bin/clang", "--version"),
            "commands": [ui_cmd, connect_cmd],
            "release_trust_root_sha256": hashlib.sha256(
                base64.b64decode(env[build_key].strip(), validate=True)
            ).hexdigest(),
            "strip_command": ["/usr/bin/strip", "-S", "-x"],
            "user_connect_unstripped_sha256": sha(symbols),
            "embedded_frontend_sha256": embedded_frontend,
            "unstripped_check": unstripped_check,
            "programs": {
                name: {
                    "arch": args.arch, "purpose": purpose,
                    "version": pins["mihomo_version"] if name == "mihomo" else args.version,
                    "sha256": sha(commands / name),
                    "digest_stage": "pre_bundle_signature" if name == "claude-guard-ui" else "signed",
                }
                for name, purpose in PROGRAMS.items()
            },
        }
        save(resources / "build-manifest.json", manifest)
        with (app / "Contents/Info.plist").open("wb") as plist:
            plistlib.dump({
                "CFBundleExecutable": "claude-guard-ui", "CFBundleIdentifier": BUNDLE_ID,
                "CFBundleName": "Claude Guard", "CFBundlePackageType": "APPL",
                "CFBundleShortVersionString": args.version, "CFBundleVersion": args.build_number,
                "CFBundleIconFile": "ClaudeGuard.icns", "LSUIElement": True,
                "ClaudeGuardEdition": "user-mode", "ClaudeGuardEditionSchema": 1,
                "ClaudeGuardReceipt": RECEIPT, "ClaudeGuardDeveloperTeam": args.team,
            }, plist)
        if beta:
            adhoc(app)
        else:
            sign(app, args.application_identity, args.team, True)
        template = (HERE / "install-guard.sh").read_text(encoding="utf-8")
        hint = re.search(r"^LEGACY_HINT='([^']+)'$", template, re.M)[1]
        guard = template.replace("@DEVELOPER_TEAM_ID@", args.team).replace("@BUILD_NUMBER@", args.build_number)
        if beta:
            incoming_hash = cdhash(app)
            guard += "\n" + (HERE / "beta-install-guard.sh").read_text().replace("@CDHASH@", incoming_hash)
        scripts = work / "scripts"
        scripts.mkdir()
        if beta:
            pin_script = (HERE / "beta-postinstall.sh").read_text().replace("@CDHASH@", incoming_hash)
            (scripts / "postinstall").write_text(pin_script)
            (scripts / "postinstall").chmod(0o755)
        product_resources = work / "resources"
        product_resources.mkdir()
        preinstall = scripts / "preinstall"
        entry = "beta_preinstall" if beta else "preflight"
        preinstall.write_text(guard + f'\n{entry} "$@"\n', encoding="utf-8")
        preinstall.chmod(0o755)
        companion = (scripts if beta else product_resources) / "usermode-uninstall.sh"
        companion.write_text(
            guard + "\n" + (HERE / "uninstall-body.sh").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        companion.chmod(0o755)
        distribution = work / "Distribution"
        distribution.write_text(
            (HERE / "Distribution.xml").read_text(encoding="utf-8")
            .replace("@LEGACY_HINT@", hint).replace("@ARCH@", args.arch)
            .replace("@BUILD_NUMBER@", args.build_number),
            encoding="utf-8",
        )
        components = work / "components"
        components.mkdir()
        component_plist = work / "Components.plist"
        run("/usr/bin/pkgbuild", "--analyze", "--root", payload, component_plist)
        run("python3", PKG_METADATA, "prepare-components", component_plist)
        raw = work / "raw.pkg"
        expanded = work / "component"
        run("/usr/bin/pkgbuild", "--root", payload, "--component-plist", component_plist,
            "--scripts", scripts, "--identifier", RECEIPT, "--version", args.build_number,
            "--install-location", "/", raw)
        run("/usr/sbin/pkgutil", "--expand", raw, expanded)
        run("python3", PKG_METADATA, "normalize-component", expanded / "PackageInfo")
        run("/usr/sbin/pkgutil", "--flatten", expanded, components / COMPONENT)
        pkg = result / f"ClaudeGuardUserMode-{args.version}-macos-{args.arch}.pkg"
        if beta:
            pkg = result / f"ClaudeGuardUserMode-PR-{source[:8]}-{args.arch}-unsigned-internal.pkg"
        run("/usr/bin/productbuild", "--distribution", distribution, "--package-path", components,
            "--resources", product_resources,
            *([] if beta else ["--sign", args.installer_identity]), pkg)
        report = verify_pkg(pkg, symbols, args.team, work / "expanded-product", beta=beta)
        save(result / "release-manifest.json", report)
        require(out("git", "rev-parse", "HEAD") == source and not out("git", "status", "--porcelain"),
                "source changed during package build")
        result.rename(args.output)
    print(args.output)


def verify_pkg(pkg, unstripped, team, expanded, ticket=False, beta=False):
    if beta:
        result = run("/usr/sbin/pkgutil", "--check-signature", pkg, capture=True, check=False)
        require("no signature" in (result.stdout + result.stderr).lower(), "unexpected installer signature")
        signature = "unsigned internal beta"
    else:
        require(re.fullmatch(r"[A-Z0-9]{10}", team), "invalid release signing team")
        signature = out("/usr/sbin/pkgutil", "--check-signature", pkg)
        require("Developer ID Installer:" in signature and f"({team})" in signature
                and "trusted timestamp" in signature, "installer signature or publisher mismatch")
    run("/usr/sbin/pkgutil", "--expand-full", pkg, expanded)
    component = expanded / COMPONENT
    require(set(expanded.rglob("PackageInfo")) == {component / "PackageInfo"}, "wrong component count")
    info = ET.parse(component / "PackageInfo").getroot()
    dist = ET.parse(expanded / "Distribution").getroot()
    require(info.get("identifier") == RECEIPT and info.get("install-location") == "/"
            and not info.findall(".//relocate") and not dist.findall(".//relocate"),
            "receipt, install location, or relocation mismatch")
    require({ref.get("id") for ref in dist.iter("pkg-ref")} == {RECEIPT}, "extra receipt in Distribution")
    require([(item.get("id"), Path(item.get("path"))) for item in info.findall("bundle")]
            == [(BUNDLE_ID, APP_PATH)], "package does not bind the standard app identity")
    require({item.name for item in (component / "Scripts").iterdir()} == ({"preinstall", "postinstall", "usermode-uninstall.sh"} if beta else {"preinstall"}), "unexpected install scripts")
    if not beta:
        require({item.name for item in (expanded / "Resources").iterdir()} == {"usermode-uninstall.sh"},
                "unexpected signed product resources")
    payload = component / "Payload"
    app = payload / APP_PATH
    if beta:
        expected = cdhash(app)
        beta_guard = (HERE / "beta-install-guard.sh").read_text().replace("@CDHASH@", expected)
        require((component / "Scripts/preinstall").read_text().endswith(beta_guard + '\nbeta_preinstall "$@"\n'),
                "wrong installer recovery pin")
        require((component / "Scripts/postinstall").read_text() ==
                (HERE / "beta-postinstall.sh").read_text().replace("@CDHASH@", expected), "wrong installer pin")
        run("/usr/bin/codesign", "--verify", "--deep", "--strict", "-R", f'=cdhash H"{expected}"', app)
    else:
        verify_signature(app, team, True)
    commands = app / "Contents/MacOS"
    resources = app / "Contents/Resources"
    with (app / "Contents/Info.plist").open("rb") as plist:
        edition = plistlib.load(plist)
    manifest = read(resources / "build-manifest.json")
    for name, value in {
        "CFBundleIdentifier": BUNDLE_ID, "CFBundleExecutable": "claude-guard-ui",
        "ClaudeGuardEditionSchema": 1, "ClaudeGuardEdition": "user-mode",
        "ClaudeGuardReceipt": RECEIPT, "ClaudeGuardDeveloperTeam": team,
        "CFBundleVersion": info.get("version"), "CFBundleShortVersionString": manifest["version"],
    }.items():
        require(edition.get(name) == value, f"unexpected signed edition field {name}")
    files = {
        app / "Contents/Info.plist", app / "Contents/_CodeSignature/CodeResources",
        *(commands / name for name in PROGRAMS),
        *(resources / name for name in RESOURCES),
    }
    dirs = {parent for file in files for parent in file.parents if parent.is_relative_to(payload)} - {payload}
    require(set(payload.rglob("*")) == files | dirs, "payload paths differ from the exact BOM")
    modes = {str(item.relative_to(payload)): stat.S_IFDIR | 0o755 for item in dirs}
    modes.update({str(item.relative_to(payload)): stat.S_IFREG | (0o755 if item.parent == commands else 0o644)
                  for item in files})
    rows = out("/usr/bin/lsbom", "-p", "fmug", component / "Bom").splitlines()
    seen = {}
    for row in rows:
        name, mode, uid, gid = row.split("\t")
        if name == ".":
            continue
        require((uid, gid) == ("0", "0") and name not in seen, f"unexpected BOM ownership or duplicate {name}")
        seen[name.removeprefix("./")] = int(mode, 8)
    require(seen == modes, "BOM modes or paths differ from the exact schema")
    require(all(item.is_file() and not item.is_symlink() for item in files), "linked payload file")
    require(all(item.is_dir() and not item.is_symlink() for item in dirs), "linked payload directory")
    require(manifest["developer_team"] == team and manifest["features"] == (FORMAL + (",internal-beta" if beta else "")).split(",")
            and manifest["build_number"] == info.get("version")
            and manifest["user_connect_unstripped_sha256"] == sha(unstripped), "compiler provenance mismatch")
    require(manifest["arch"] == platform.machine(), "need the matching native architecture for L3")
    for name in PROGRAMS:
        binary = commands / name
        require(out("/usr/bin/lipo", "-archs", binary) == manifest["arch"], f"wrong Mach-O architecture: {name}")
        record = manifest["programs"][name]
        require(record["arch"] == manifest["arch"] and record["purpose"] == PROGRAMS[name],
                f"missing Mach-O provenance: {name}")
        if name != "claude-guard-ui":
            if beta:
                cdhash(binary)
                run("/usr/bin/codesign", "--verify", "--strict", binary)
            else:
                verify_signature(binary, team)
            require(record["digest_stage"] == "signed" and record["sha256"] == sha(binary),
                    f"signed binary digest mismatch: {name}")
    expected_sources = asset_sources(ARCHES[manifest["arch"]][1])
    require("geo" not in manifest
            and read(resources / "asset-sources.json") == expected_sources
            and manifest["programs"]["mihomo"]["version"] == expected_sources["mihomo"]["version"]
            and sha(resources / MIHOMO_LICENSE) == MIHOMO_LICENSE_SHA256,
            "formal asset manifest or pinned mihomo license does not match")
    reject_qa(unstripped, True)
    mode = json.loads(out(commands / "user-connect", "--print-build-info"))["identity_mode"]
    require(mode == ("internal-beta" if beta else "developer-id"), "runner identity mode mismatch")
    final_scan = reject_qa(commands / "user-connect", False)
    require(check_ui(commands / "claude-guard-ui") == manifest["embedded_frontend_sha256"],
            "embedded assets changed between compilation and the signed payload")
    report = {
        "package_sha256": sha(pkg), "installer_signature": signature, "build": manifest,
        "user_connect_signed_stripped_check": final_scan,
        "signed_mach_o_sha256": {name: sha(commands / name) for name in PROGRAMS},
        "notarization": "pending",
    }
    if ticket:
        report["notarization"] = out("/usr/bin/xcrun", "stapler", "validate", pkg)
        assessed = run("/usr/sbin/spctl", "--assess", "--type", "install", "-vv", pkg, capture=True)
        report["gatekeeper"] = assessed.stdout + assessed.stderr
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    building = commands.add_parser("build")
    building.add_argument("--arch", choices=ARCHES, required=True)
    building.add_argument("--stage", type=Path, required=True)
    building.add_argument("--output", type=Path, required=True)
    for name in ("version", "build-number", "team", "application-identity", "installer-identity"):
        building.add_argument(f"--{name}", required=True)
    internal = commands.add_parser("build-internal-beta", help="unsigned installer, pinned ad-hoc app")
    internal.add_argument("--arch", required=True, choices=["arm64"])
    internal.add_argument("--stage", required=True, type=Path)
    internal.add_argument("--output", required=True, type=Path)
    internal.add_argument("--version", required=True)
    internal.add_argument("--build-number", required=True)
    internal.set_defaults(team="", application_identity=None, installer_identity=None)
    checks = commands.add_parser("check-builds")
    checks.add_argument("--team", required=True)
    for mode in ("verify", "notarize"):
        command = commands.add_parser(mode)
        command.add_argument("pkg", type=Path)
        command.add_argument("--unstripped", type=Path, required=True)
        command.add_argument("--team", required=True)
        if mode == "notarize":
            command.add_argument("--keychain-profile", required=True)
        else:
            command.add_argument("--require-ticket", action="store_true")
    args = parser.parse_args()
    try:
        if args.command in ("build", "build-internal-beta"):
            build(args)
        elif args.command == "check-builds":
            check_builds(args)
        else:
            package = args.pkg.resolve(strict=True)
            unstripped = args.unstripped.resolve(strict=True)
            with tempfile.TemporaryDirectory(prefix="cg-usermode-verify-") as tmp:
                work = Path(tmp)
                if args.command == "notarize":
                    verify_pkg(package, unstripped, args.team, work / "before")
                    submitted = run("/usr/bin/xcrun", "notarytool", "submit", package,
                                    "--keychain-profile", args.keychain_profile, "--wait",
                                    "--output-format", "json", capture=True)
                    result = json.loads(submitted.stdout)
                    require(result.get("status") == "Accepted", f"notarization not accepted: {result.get('id')}")
                    run("/usr/bin/xcrun", "stapler", "staple", package)
                    report = verify_pkg(package, unstripped, args.team, work / "after", ticket=True)
                    report["notary_submission"] = result
                else:
                    report = verify_pkg(package, unstripped, args.team, work / "expanded", args.require_ticket)
                print(json.dumps(report, ensure_ascii=False, indent=2))
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError, ET.ParseError) as error:
        parser.exit(1, f"ERROR: {error}\n")


if __name__ == "__main__":
    main()
