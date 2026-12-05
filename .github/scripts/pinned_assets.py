"""Download only exact release members and verify bytes before use."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener
import zipfile

PINNED_KERNEL = {"darwin-arm64": 734505029, "windows-amd64": 734504977}
STAGE = Path(os.environ["RUNNER_TEMP"]) / "cg-pinned-assets"


class GitHubRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        url = urlparse(newurl)
        if url.scheme != "https" or url.hostname not in {
            "api.github.com", "github.com", "release-assets.githubusercontent.com",
            "objects.githubusercontent.com",
        }:
            raise ValueError("unexpected asset redirect")
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is not None and url.hostname != "api.github.com":
            for key in list(redirected.headers):
                if key.lower() == "authorization":
                    redirected.headers.pop(key)
            for key in list(redirected.unredirected_hdrs):
                if key.lower() == "authorization":
                    redirected.unredirected_hdrs.pop(key)
        return redirected


def open_api(path, accept):
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    opener = build_opener(GitHubRedirects())

    def send(auth_token):
        req = Request("https://api.github.com/repos/" + path, headers={
            "Accept": accept, "User-Agent": "claude-guard-ci",
            "X-GitHub-Api-Version": "2022-11-28",
        })
        if auth_token:
            # Keep Authorization scoped to the initial api.github.com request only.
            req.add_unredirected_header("Authorization", f"Bearer {auth_token}")
        return opener.open(req, timeout=90)

    try:
        return send(token)
    except HTTPError as exc:
        if token and exc.code in (401, 403):
            exc.close()
            print(
                f"GitHub API token request returned HTTP {exc.code}; retrying without token",
                flush=True,
            )
            return send("")
        raise


def members(repo, release_id, tag, *, require_immutable=False):
    with open_api(f"{repo}/releases/{release_id}", "application/vnd.github+json") as res:
        release = json.load(res)
    if release["id"] != release_id or release["tag_name"] != tag:
        raise ValueError("release identity mismatch")
    if require_immutable and (release.get("immutable") is not True or release.get("draft") is not False):
        raise ValueError("published immutable Geo release required")
    return {item["id"]: item for item in release["assets"]}


def verified_copy(stream, dest, size, digest):
    total = 0
    h = hashlib.sha256()
    with dest.open("xb") as output:
        while chunk := stream.read(1024 * 1024):
            total += len(chunk)
            if total > size:
                raise ValueError(f"oversized {dest.name}")
            h.update(chunk)
            output.write(chunk)
    if total != size or h.hexdigest() != digest:
        raise ValueError(f"length or digest mismatch for {dest.name}")
    print(f"Verified {dest.name} bytes={total} sha256={digest}", flush=True)


def fetch(repo, items, asset_id, name, size, digest):
    row = items.get(asset_id, {})
    if (row.get("name"), row.get("size"), row.get("digest")) != (
        name, size, "sha256:" + digest
    ):
        raise ValueError(f"fixed release member mismatch for {name}")
    dest = STAGE / name
    print(f"Fetching {repo} asset={asset_id} name={name}", flush=True)
    with open_api(f"{repo}/releases/assets/{asset_id}", "application/octet-stream") as res:
        verified_copy(res, dest, size, digest)
    return dest


def main(target):
    manifest = json.loads(Path("packaging/assets-manifest.json").read_text())
    spec = manifest["mihomo"]["targets"][target]
    STAGE.mkdir(mode=0o700)
    repo = "MetaCubeX/mihomo"
    items = members(repo, 441332223, manifest["mihomo"]["version"])
    archive = fetch(repo, items, PINNED_KERNEL[target], spec["archive_name"],
                    spec["archive_size"], spec["archive_sha256"])
    binary = STAGE / spec["install_binary_name"]
    if target == "windows-amd64":
        with zipfile.ZipFile(archive) as z:
            entries = z.infolist()
            if len(entries) != 1:
                raise ValueError("unexpected zip member count")
            member = entries[0]
            if (Path(member.filename).name != member.filename
                    or not member.filename.lower().endswith(".exe")
                    or member.file_size != spec["binary_size"]
                    or stat.S_ISLNK(member.external_attr >> 16)):
                raise ValueError("unexpected executable member")
            with z.open(member) as stream:
                verified_copy(stream, binary, spec["binary_size"], spec["binary_sha256"])
    else:
        with gzip.open(archive, "rb") as stream:
            verified_copy(stream, binary, spec["binary_size"], spec["binary_sha256"])
        binary.chmod(0o700)

    geo = manifest["geo_databases"]
    repo = "Xpectuer/claude-guard"
    if geo["source_repo"] != repo:
        raise ValueError("unexpected Geo source repository")
    items = members(repo, geo["release_id"], geo["release_tag"], require_immutable=True)
    for name in ("geoip.metadb", "geosite.dat"):
        spec = geo["assets"][name]
        asset_id = spec["asset_id"]
        if spec["url"] != f"https://api.github.com/repos/{repo}/releases/assets/{asset_id}":
            raise ValueError(f"unexpected fixed Geo asset URL for {name}")
        fetch(repo, items, asset_id, name, spec["size"], spec["sha256"])


if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except HTTPError as exc:
        sys.exit(f"GitHub asset API HTTP {exc.code}")
    except URLError:
        sys.exit("GitHub asset API connection failed")
