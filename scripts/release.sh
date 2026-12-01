#!/bin/bash
# This script builds for release and puts api secrets in relevant files
#
# Needs CREDS_FILE_PASSWORD: the passphrase that scripts/credentials.ts.gpg
# was encrypted with (a fork has to create its own, see scripts/build.sh).

# Stop at the first failure. Without this a failed decryption used to be
# ignored and the build then failed later with only "Missing info".
set -euo pipefail

WORKSPACE="${GITHUB_WORKSPACE:-$(pwd)}"
CREDS_FILE="$WORKSPACE/src/models/credentials.ts"

if [ -z "${CREDS_FILE_PASSWORD:-}" ]; then
  echo "Error: CREDS_FILE_PASSWORD is not set" >&2
  exit 1
fi

# Decrypt to a temporary file first, so a failure never destroys the
# credentials.ts template that is checked in.
DECRYPTED=$(mktemp)
trap 'rm -f "$DECRYPTED"' EXIT

# Insert secrets
if ! gpg --quiet --batch --yes --decrypt --passphrase="$CREDS_FILE_PASSWORD" \
  --output "$DECRYPTED" "$WORKSPACE/scripts/credentials.ts.gpg"; then
  echo "Error: could not decrypt scripts/credentials.ts.gpg with CREDS_FILE_PASSWORD." >&2
  echo "       Either the password is wrong, or that file was encrypted with a different one." >&2
  exit 1
fi

# Say exactly which values are missing (names only, never the values).
node "$WORKSPACE/scripts/check-credentials.js" "$DECRYPTED"

cp "$DECRYPTED" "$CREDS_FILE"

# Build release
bash scripts/build.sh prod

tar -cvzf release.tar.gz release/*
