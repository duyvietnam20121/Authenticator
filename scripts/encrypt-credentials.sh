#!/bin/bash
# Creates scripts/credentials.ts.gpg for a fork: asks for the five API values,
# checks them, encrypts them, and decrypts the result again to prove that CI
# (scripts/release.sh) will be able to read it.
#
# Usage:
#   bash scripts/encrypt-credentials.sh [output-file]
#
# The passphrase you choose here is the value to store in the GitHub secret
# CREDS_FILE_PASSWORD. It is not saved anywhere by this script.
#
# Every value can also come from an environment variable instead of a prompt
# (handy for scripting): CRED_DRIVE_CLIENT_ID, CRED_DRIVE_CLIENT_SECRET,
# CRED_DROPBOX_CLIENT_ID, CRED_ONEDRIVE_CLIENT_ID, CRED_ONEDRIVE_CLIENT_SECRET
# and CREDS_FILE_PASSWORD. An empty answer becomes the placeholder "unused".
#
# Nothing sensitive is written inside the repository: the plain credentials.ts
# only ever exists in a private temporary directory that is removed on exit.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUTPUT="${1:-$SCRIPT_DIR/credentials.ts.gpg}"
PLACEHOLDER="unused"

die() {
  echo "Error: $*" >&2
  exit 1
}

command -v gpg >/dev/null 2>&1 ||
  die "gpg is not installed. On Windows use Git Bash (it ships gpg) or install Gpg4win."
command -v node >/dev/null 2>&1 || die "node is not installed."

# Private temp dir (owner-only), always removed, including on errors.
umask 077
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# ask VARIABLE_NAME "prompt" visible|hidden
# Uses the environment variable of that name if it is set, otherwise prompts.
ask() {
  local name="$1" prompt="$2" mode="$3" value
  if [ -n "${!name+x}" ]; then
    value="${!name}"
  elif [ "$mode" = "hidden" ]; then
    IFS= read -rsp "$prompt" value
    echo >&2   # stderr: stdout is captured as the value
  else
    IFS= read -rp "$prompt" value
  fi
  printf '%s' "$value"
}

# A value is written into a double-quoted TypeScript string, so it must not
# contain a quote, a backslash or control characters.
validate() {
  local label="$1" value="$2"
  if [[ "$value" == *'"'* || "$value" == *'\'* || "$value" =~ [[:cntrl:]] ]]; then
    die "$label must not contain double quotes, backslashes or control characters."
  fi
}

echo "Enter the five API values. Press Enter to use the placeholder \"$PLACEHOLDER\""
echo "(the matching backup service will then not work, but the build will succeed)."
echo

DRIVE_ID="$(ask CRED_DRIVE_CLIENT_ID "Google Drive client ID: " visible)"
DRIVE_SECRET="$(ask CRED_DRIVE_CLIENT_SECRET "Google Drive client secret (hidden): " hidden)"
DROPBOX_ID="$(ask CRED_DROPBOX_CLIENT_ID "Dropbox app key (client ID): " visible)"
ONEDRIVE_ID="$(ask CRED_ONEDRIVE_CLIENT_ID "OneDrive (Microsoft) client ID: " visible)"
ONEDRIVE_SECRET="$(ask CRED_ONEDRIVE_CLIENT_SECRET "OneDrive client secret (hidden): " hidden)"

DRIVE_ID="${DRIVE_ID:-$PLACEHOLDER}"
DRIVE_SECRET="${DRIVE_SECRET:-$PLACEHOLDER}"
DROPBOX_ID="${DROPBOX_ID:-$PLACEHOLDER}"
ONEDRIVE_ID="${ONEDRIVE_ID:-$PLACEHOLDER}"
ONEDRIVE_SECRET="${ONEDRIVE_SECRET:-$PLACEHOLDER}"

validate "Google Drive client ID" "$DRIVE_ID"
validate "Google Drive client secret" "$DRIVE_SECRET"
validate "Dropbox app key" "$DROPBOX_ID"
validate "OneDrive client ID" "$ONEDRIVE_ID"
validate "OneDrive client secret" "$ONEDRIVE_SECRET"

echo
if [ -n "${CREDS_FILE_PASSWORD+x}" ]; then
  PASSPHRASE="$CREDS_FILE_PASSWORD"
else
  echo "Choose a passphrase to encrypt the file with. Store the SAME value in the"
  echo "GitHub secret CREDS_FILE_PASSWORD. Use a long random one (at least 12 characters)."
  PASSPHRASE="$(ask __none__ "Passphrase (hidden): " hidden)"
  CONFIRM="$(ask __none__ "Repeat passphrase (hidden): " hidden)"
  [ "$PASSPHRASE" = "$CONFIRM" ] || die "the two passphrases are different."
fi
[ "${#PASSPHRASE}" -ge 12 ] || die "the passphrase must be at least 12 characters."

# Same shape as src/models/credentials.ts, written as UTF-8 (no BOM, LF).
CREDS="$WORK/credentials.ts"
cat >"$CREDS" <<EOF
export function getCredentials() {
  return {
    drive: {
      client_id: "$DRIVE_ID", // Google client ID
      client_secret: "$DRIVE_SECRET", // Google client secret
    },
    dropbox: {
      client_id: "$DROPBOX_ID", // Dropbox client ID
    },
    onedrive: {
      client_id: "$ONEDRIVE_ID", // Microsoft Identity client ID
      client_secret: "$ONEDRIVE_SECRET", // Microsoft Identity client secret
    },
  };
}
EOF

echo
node "$SCRIPT_DIR/check-credentials.js" "$CREDS"

# Encrypt to a temporary file; the real output is only replaced after the
# round trip below succeeds.
printf '%s' "$PASSPHRASE" >"$WORK/passphrase"
gpg --quiet --batch --yes --symmetric --cipher-algo AES256 \
  --passphrase-file "$WORK/passphrase" \
  --output "$WORK/credentials.ts.gpg" "$CREDS"

# Decrypt exactly the way scripts/release.sh does and compare.
gpg --quiet --batch --yes --decrypt --passphrase="$PASSPHRASE" \
  --output "$WORK/roundtrip.ts" "$WORK/credentials.ts.gpg" ||
  die "could not decrypt the file that was just created."
cmp -s "$CREDS" "$WORK/roundtrip.ts" || die "the decrypted file differs from the original."
node "$SCRIPT_DIR/check-credentials.js" "$WORK/roundtrip.ts" >/dev/null ||
  die "the decrypted file failed the credentials check."

mv "$WORK/credentials.ts.gpg" "$OUTPUT"

echo
echo "Created $OUTPUT"
echo "Verified: it decrypts with your passphrase and all five values are present."
echo
echo "Next steps:"
echo "  1. GitHub: Settings -> Secrets and variables -> Actions -> set the secret"
echo "     CREDS_FILE_PASSWORD to the passphrase you just chose."
echo "  2. Commit and push ONLY the encrypted file (scripts/credentials.ts.gpg)."
echo "     Do not commit src/models/credentials.ts with real values in it."
