#!/usr/bin/env bash
# verify-versions.sh - Live version verification for SMPP↔Telegram Gateway
# Usage: bash scripts/verify-versions.sh > /tmp/versions-$(date +%Y%m%d).txt
# Schedule: Monthly CI audit

set -euo pipefail

export CI=true DEBIAN_FRONTEND=noninteractive GIT_TERMINAL_PROMPT=0 GCM_INTERACTIVE=never
export HOMEBREW_NO_AUTO_UPDATE=1 GIT_EDITOR=: EDITOR=: VISUAL='' PAGER=cat

readonly REPORT_DATE=$(date -u +"%Y-%m-%d %H:%M:%S UTC")

echo "# Version Verification Report"
echo "**Date**: $REPORT_DATE"
echo "**Rust**: $(rustc --version)"
echo "**Cargo**: $(cargo --version)"
echo

# Crates verification via crates.io API
verify_crate() {
    local crate_name=$1
    local expected=$2
    local version=$(curl -s -H "User-Agent: opencode-librarian" "https://crates.io/api/v1/crates/$crate_name" 2>/dev/null | jq -r '.crate.max_version // "ERROR"')
    
    if [[ "$version" == "ERROR" ]]; then
        echo "❌ $crate_name: FAIL"
    elif [[ "$version" == "$expected" ]]; then
        echo "✅ $crate_name: $version"
    else
        echo "⚠️  $crate_name: $version (expected $expected)"
    fi
}

echo "## Email Stack"
verify_crate "lettre" "0.11.26"
verify_crate "async-imap" "0.12.0"
verify_crate "mail-builder" "2.0.1"

echo
echo "## REST API"
verify_crate "axum" "0.8.9"
verify_crate "tower" "0.5.3"
verify_crate "utoipa" "6.0.0"

echo
echo "## SIP"
verify_crate "rsipstack" "0.8.13"

echo
echo "## HA"
verify_crate "kube" "5.3.0"
verify_crate "sqlx" "0.9.1"
verify_crate "openraft" "0.10.2"

echo
echo "## Cargo Tools"
verify_crate "cargo-nextest" "0.9.154"
verify_crate "cargo-deny" "0.22.3"
verify_crate "cargo-audit" "0.23.0"
verify_crate "typos-cli" "1.53.0"

echo
echo "## GitHub Actions (commit SHAs)"
for repo tag in \
  "actions/checkout:v7.0.1" \
  "dtolnay/rust-toolchain:master" \
  "Swatinem/rust-cache:v2.9.3" \
  "docker/build-push-action:v0.36.0"
do
  IFS=':' read -r r t <<< "$repo $tag"
  sha=$(git ls-remote "https://github.com/$r.git" "refs/tags/$t" 2>/dev/null | awk '{print $1}' || echo "?")
  echo "$r $t: $sha"
done

echo
echo "## System Tools"
curl -s "https://api.github.com/repos/aquasecurity/trivy/releases/latest" -H "User-Agent: opencode-librarian" 2>/dev/null | jq -r '"trivy: " + .tag_name' || echo "trivy: (check manually)"
curl -s "https://api.github.com/repos/sigstore/cosign/releases/latest" -H "User-Agent: opencode-librarian" 2>/dev/null | jq -r '"cosign: " + .tag_name' || echo "cosign: (check manually)"
