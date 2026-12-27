#!/usr/bin/env bash
# Usage: check-artefacts.sh <tag>. Fails unless dist/ holds the release archives and checksums in the layout consumers depend on.
set -euo pipefail
tag="$1"
cd dist
for target in aarch64-apple-darwin x86_64-apple-darwin aarch64-unknown-linux-gnu x86_64-unknown-linux-gnu; do
  name="tailnetd-${tag}-${target}"
  members="$(tar -tzf "${name}.tar.gz" | grep -v '/$')"
  if [ "${members}" != "${name}/tailnetd" ]; then
    echo "${name}.tar.gz holds: ${members}" >&2
    exit 1
  fi
  grep -qE "^[0-9a-f]{64}  ${name}\.tar\.gz$" "${name}.tar.gz.sha256"
  shasum -a 256 -c "${name}.tar.gz.sha256"
done
mkdir -p smoke
tar -xzf "tailnetd-${tag}-x86_64-unknown-linux-gnu.tar.gz" -C smoke
reported="$("smoke/tailnetd-${tag}-x86_64-unknown-linux-gnu/tailnetd" version)"
if [ "${reported}" != "${tag}" ]; then
  echo "binary reports ${reported}, expected ${tag}" >&2
  exit 1
fi
