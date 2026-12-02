#!/bin/bash
# Builds the production release archive (release.tar.gz).
#
# No secrets are needed: the extension no longer talks to any third-party
# cloud service, so there are no API keys to inject.

set -euo pipefail

cd "${GITHUB_WORKSPACE:-$(pwd)}"

bash scripts/build.sh prod

tar -cvzf release.tar.gz release/*
