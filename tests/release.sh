#!/bin/sh
# Builds dist/ for a release: hostowl.tar.gz, install.sh and SHA256SUMS.
set -eu
cd "$(dirname "$0")/.."
rm -rf dist; mkdir dist
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime='2026-01-01 00:00Z' -cf - hostowl.py install.sh LICENSE README.md | gzip -9n > dist/hostowl.tar.gz
cp install.sh dist/
cd dist && sha256sum hostowl.tar.gz install.sh > SHA256SUMS && cat SHA256SUMS
