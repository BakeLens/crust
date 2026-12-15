#!/bin/bash
# Exercise only version selection. No network, builds, or changes to the host.
set -e
# shellcheck source=scripts/install-common.sh
source "$(dirname "$0")/install-common.sh"

download() { printf '%s\n' "$release_json"; }
git() {
    [[ "$*" == "clone --depth 1 --branch $expected_ref "* ]] || exit 2
    [[ "$expected_ref" != missing ]]
}

release_json='{"tag_name": "v4.4.0"}'
VERSION=latest
resolve_version
[[ "$VERSION" == v4.4.0 ]]
for expected_ref in "$VERSION" main; do
    clone_repo "$expected_ref" unused
done

# Distinguish an expected installer error from a retry with a different ref.
expected_ref=missing
if (clone_repo "$expected_ref" unused); then exit 1; else [[ $? == 1 ]]; fi
VERSION=latest
release_json='{}'
if (resolve_version); then exit 1; fi
download() { return 1; }
if (resolve_version); then exit 1; fi
