#!/usr/bin/env python3
"""Prepare component metadata and verify the actual flat macOS installer."""

import argparse
import plistlib
from pathlib import Path, PurePosixPath
import stat
import subprocess
import tempfile
import xml.etree.ElementTree as ET


CORE_ID = "com.claudeguard.pkg.core"
UI_ID = "com.team.claude-guard"
APP = PurePosixPath("/Applications/Claude Guard.app")
UI = APP / "Contents/MacOS/claude-guard-ui"


def prepare_components(path, service_only):
    with path.open("rb") as stream:
        components = plistlib.load(stream)

    def apply_policy(bundles):
        for bundle in bundles:
            yield bundle["RootRelativeBundlePath"]
            bundle.update(
                BundleIsRelocatable=False,
                BundleIsVersionChecked=False,
                BundleHasStrictIdentifier=True,
                BundleOverwriteAction="upgrade",
            )
            yield from apply_policy(bundle.get("ChildBundles", []))

    paths = list(apply_policy(components))
    if not service_only and paths.count(str(APP.relative_to("/"))) != 1:
        raise ValueError(f"{path}: expected exactly one component at {APP.relative_to('/')}")
    with path.open("wb") as stream:
        plistlib.dump(components, stream)


def normalize_component(path):
    tree = ET.parse(path)
    root = tree.getroot()
    # pkgbuild can serialize disabled relocation as <relocate/>. Remove only
    # that empty placeholder and fail if pkgbuild actually enabled relocation.
    relocation_nodes = root.findall(".//relocate")
    for node in relocation_nodes:
        if node not in root or node.attrib or len(node) or (node.text or "").strip():
            raise ValueError(f"{path}: pkgbuild emitted a nonempty <relocate> element")
        root.remove(node)
    if relocation_nodes:
        tree.write(path, encoding="utf-8", xml_declaration=True)


def destination(install_location, relative_path):
    relative = PurePosixPath(relative_path)
    if not relative_path or relative.is_absolute() or ".." in relative.parts:
        raise ValueError(f"invalid payload-relative path {relative_path!r}")
    return PurePosixPath(install_location) / relative


def check_xml(path, tag):
    root = ET.parse(path).getroot()
    if root.tag != tag:
        raise ValueError(f"{path}: expected <{tag}>")
    relocations = sum(node.tag.split("}")[-1] == "relocate" for node in root.iter())
    if relocations:
        raise ValueError(f"{path}: <relocate> elements={relocations}; expected 0")
    return root


def verify_expanded(expanded, service_only):
    package_infos = sorted(expanded.rglob("PackageInfo"))
    distributions = sorted(expanded.rglob("Distribution"))
    if not package_infos or not distributions:
        raise ValueError("expected an expanded product with Distribution and component PackageInfo")

    components = {}
    for path in package_infos:
        info = check_xml(path, "pkg-info")
        if info.get("relocatable", "false") != "false":
            raise ValueError(f"{path}: component install-location is relocatable")
        identifier = info.attrib["identifier"]
        if identifier in components:
            raise ValueError(f"{path}: duplicate component identifier {identifier}")
        components[identifier] = (path, info)
        print(f"PackageInfo {path.relative_to(expanded)}: <relocate> elements=0")
    if CORE_ID not in components:
        raise ValueError(f"missing PackageInfo for receipt {CORE_ID}")

    for path in distributions:
        distribution = check_xml(path, "installer-gui-script")
        refs = {
            (ref.attrib.get("id"), ref.text.strip().removeprefix("#"))
            for ref in distribution.iter("pkg-ref") if ref.text and ref.text.strip()
        }
        for identifier, (info_path, _) in components.items():
            if (identifier, info_path.parent.name) not in refs:
                raise ValueError(f"{path}: missing pkg-ref for {identifier} ({info_path.parent.name})")
        print(f"Distribution {path.relative_to(expanded)}: component references verified")

    for identifier, (path, info) in components.items():
        location = info.attrib["install-location"]
        if identifier == CORE_ID and location != "/":
            raise ValueError(f"{path}: install-location={location!r}; expected '/'")
        if not PurePosixPath(location).is_absolute() or ".." in PurePosixPath(location).parts:
            raise ValueError(f"{path}: invalid install-location={location!r}")

        version_checked = {item.get("id") for item in info.findall("bundle-version/bundle")}
        strict_identifier = {item.get("id") for item in info.findall("strict-identifier/bundle")}
        upgrade = {item.get("id") for item in info.findall("upgrade-bundle/bundle")}
        bundles = []
        for bundle in info.findall("bundle"):
            bundle_id = bundle.attrib["id"]
            bundle_path = destination(location, bundle.attrib["path"])
            if bundle_id == UI_ID or bundle_path == APP:
                bundles.append((bundle_id, bundle_path))
            if bundle_id in version_checked or bundle_id not in strict_identifier or bundle_id not in upgrade:
                raise ValueError(f"{path}: expected version checks off, strict identifier and upgrade for {bundle_id}")
        listing = subprocess.check_output(
            ["/usr/bin/lsbom", "-p", "fmug", str(path.with_name("Bom"))], text=True,
        )
        executables = []
        for row in listing.splitlines():
            fields = row.split("\t")
            if destination(location, fields[0]) == UI:
                executables.append(fields[1:])

        if service_only or identifier != CORE_ID:
            if bundles or executables:
                raise ValueError(f"{path}: unexpected desktop payload outside the desktop core component")
            continue

        if bundles != [(UI_ID, APP)]:
            raise ValueError(f"{path}: expected bundle {UI_ID} at {APP}")
        if executables != [[f"{stat.S_IFREG | 0o755:o}", "0", "0"]]:
            raise ValueError(f"{path.with_name('Bom')}: expected regular executable {UI} (0755, uid:gid 0:0)")
        print(f"PackageInfo {CORE_ID}: install-location={location} bundle-id={UI_ID} destination={APP}")
        print(f"Bom {CORE_ID}: {UI} mode=0755 uid=0 gid=0")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("prepare-components", "normalize-component", "verify"):
        command = commands.add_parser(name)
        command.add_argument("path", type=Path)
        if name != "normalize-component":
            command.add_argument("--service-only", action="store_true")
    args = parser.parse_args()
    try:
        if args.command == "prepare-components":
            prepare_components(args.path, args.service_only)
        elif args.command == "normalize-component":
            normalize_component(args.path)
        else:
            with tempfile.TemporaryDirectory(prefix="cg-pkg-verify-") as work:
                expanded = Path(work) / "expanded"
                subprocess.run(["/usr/sbin/pkgutil", "--expand", str(args.path), str(expanded)], check=True)
                verify_expanded(expanded, args.service_only)
            print("PASS pkgutil --expand: zero <relocate> elements and verified payload")
    except (KeyError, OSError, ValueError, ET.ParseError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"ERROR: {error}\n")


if __name__ == "__main__":
    main()
