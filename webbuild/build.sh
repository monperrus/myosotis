#!/bin/sh
# Rebuild myosotis/_web/age.bundle.js: typage (npm age-encryption, pinned in package-lock.json) and its
# @noble/@scure dependencies in one IIFE exposing `age`. Run from this directory; then update
# BUNDLE_SHA256 in tests/test_web.py after reviewing the diff of package-lock.json.
set -eu
npm ci --ignore-scripts --silent
./node_modules/.bin/esbuild entry.js --bundle --format=iife --global-name=age --minify \
  --legal-comments=eof --target=es2022 --outfile=../myosotis/_web/age.bundle.js
sha256sum ../myosotis/_web/age.bundle.js
