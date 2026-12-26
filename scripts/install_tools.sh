#!/usr/bin/env bash
# ReconXploit - install the external tools the phase modules call.
#
# Only tools that the code actually runs are listed. Each one is optional: a
# missing binary makes its phase log a warning and return no results.
#
# This script is not exercised in CI. It downloads third-party software with
# "go install"; read it before running it.

set -euo pipefail

if ! command -v go >/dev/null 2>&1; then
    echo "Go is required (https://go.dev/dl/). Install it and re-run." >&2
    exit 1
fi
echo "Go found: $(go version)"

# name | go install path (with version)
GO_TOOLS=(
    "subfinder|github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
    "assetfinder|github.com/tomnomnom/assetfinder@latest"
    "amass|github.com/owasp-amass/amass/v4/...@master"
    "httpx|github.com/projectdiscovery/httpx/cmd/httpx@latest"
    "naabu|github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"
    "nuclei|github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
    "gau|github.com/lc/gau/v2/cmd/gau@latest"
    "waybackurls|github.com/tomnomnom/waybackurls@latest"
    "gowitness|github.com/sensepost/gowitness@latest"
)

GOBIN_DIR="$(go env GOPATH)/bin"

for entry in "${GO_TOOLS[@]}"; do
    name="${entry%%|*}"
    path="${entry#*|}"
    # Look in GOPATH/bin, not PATH: the Python "httpx" package ships a command
    # with the same name as ProjectDiscovery httpx.
    if [ -x "$GOBIN_DIR/$name" ]; then
        echo "ok       $name"
    else
        echo "install  $name"
        go install "$path"
    fi
done

echo
for name in nmap findomain; do
    if command -v "$name" >/dev/null 2>&1; then
        echo "ok       $name"
    else
        echo "missing  $name (not installable with go install)"
    fi
done

cat <<MSG

Not installed by this script:
  nmap       brew install nmap | apt-get install nmap
  findomain  prebuilt binaries: https://github.com/Findomain/Findomain/releases

Make sure $GOBIN_DIR is on PATH.
If "httpx -version" does not print a ProjectDiscovery banner, the Python httpx
command is shadowing it: set tools.httpx in config/settings.yaml (or export
RECON_TOOL_HTTPX) to $GOBIN_DIR/httpx.
MSG
