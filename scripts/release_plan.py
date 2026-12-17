"""Plan hosted builds and verify Apple files staged on a release draft."""

import hashlib
import json
import os
import subprocess
from pathlib import Path

ARM = "crust-darwin-arm64"
IOS = "Libcrust.xcframework.zip"
CHECKSUM = IOS + ".sha256"
TARGETS = (
    ("ubuntu-latest", "linux", "amd64"),
    ("ubuntu-24.04-arm", "linux", "arm64"),
    ("macos-15-intel", "darwin", "amd64"),
    ("macos-latest", "darwin", "arm64"),
    ("windows-latest", "windows", "amd64"),
)


def matrix(prebuilt):
    builds = []
    for runner, goos, goarch in TARGETS:
        asset = f"crust-{goos}-{goarch}" + (".exe" if goos == "windows" else "")
        if asset not in prebuilt:
            builds.append(
                {"os": runner, "goos": goos, "goarch": goarch, "asset": asset}
            )
    return builds


def select(releases, tag, commit):
    drafts = [r for r in releases if r["tag_name"] == tag and r["draft"]]
    if not drafts:
        return {}
    (draft,) = drafts
    assets = {
        a["name"]: a for a in draft["assets"] if a["name"] in (ARM, IOS, CHECKSUM)
    }
    if not assets:
        return {}
    if draft["target_commitish"] != commit:
        raise ValueError("Apple draft must target the full release commit")
    if (IOS in assets) != (CHECKSUM in assets):
        raise ValueError("Expected both the iOS archive and checksum")
    return assets


def stage(assets, directory, download):
    directory.mkdir()
    for name, asset in assets.items():
        path = directory / name
        with path.open("xb") as out:
            download(asset["id"], out)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if not path.stat().st_size or asset["digest"] != "sha256:" + digest:
            raise ValueError(f"Invalid staged asset: {name}")
    if (
        IOS in assets
        and (directory / CHECKSUM).read_text().strip() != assets[IOS]["digest"][7:]
    ):
        raise ValueError("iOS checksum mismatch")


def main():
    assets = {}
    if os.environ["GITHUB_EVENT_NAME"] == "push":
        root = f"repos/{os.environ['GITHUB_REPOSITORY']}/releases"
        releases = subprocess.check_output(["gh", "api", root + "?per_page=100"])
        assets = select(
            json.loads(releases),
            os.environ["GITHUB_REF_NAME"],
            os.environ["GITHUB_SHA"],
        )

        def download(asset_id, out):
            subprocess.run(
                [
                    "gh",
                    "api",
                    f"{root}/assets/{asset_id}",
                    "-H",
                    "Accept: application/octet-stream",
                ],
                stdout=out,
                check=True,
            )

        if assets:
            stage(assets, Path("prebuilt"), download)

    with open(os.environ["GITHUB_OUTPUT"], "a") as out:
        print("builds=" + json.dumps(matrix(assets)), file=out)
        print("staged=" + json.dumps(bool(assets)), file=out)
        print("ios=" + json.dumps(IOS in assets), file=out)


if __name__ == "__main__":
    main()
