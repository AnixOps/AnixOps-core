#!/usr/bin/env bash

set -euo pipefail

mode="${1:-full}"
case "${mode}" in
  fast|full) ;;
  *) echo "usage: $0 fast|full" >&2; exit 2 ;;
esac

fail() {
  echo "::error::repository policy (${mode}) failed: $*" >&2
  exit 1
}

require_file() {
  [[ -f "$1" ]] || fail "missing required file: $1"
}

require_text() {
  local pattern="$1"
  local path="$2"
  grep -Fq -- "${pattern}" "${path}" || fail "missing contract '${pattern}' in ${path}"
}

for path in \
  AGENT.md AGENTS.md CLAUDE.md CONTRIBUTING.md README.md ROADMAP.md TODO.md CHANGELOG.md \
  LICENSE Cargo.toml Cargo.lock docs/ci-cd-policy.md docs/manual-intervention.md \
  .github/copilot-instructions.md .github/scripts/detect-ci-changes.sh \
  .github/workflows/ci.yml .github/workflows/release.yml .github/workflows/release-tag.yml; do
  require_file "${path}"
done

tracked_paths="$(git ls-files)"
if grep -En '(^|/)(target|dist|node_modules|coverage|\.next|\.turbo|\.gradle|DerivedData)(/|$)' <<<"${tracked_paths}"; then
  fail "tracked build output is forbidden"
fi
# The OpenWrt feed's apk public keys (apps/mesh-node/openwrt/keys/apk/*.pem,
# docs/deploy/openwrt.md) are the one exception: each must be exactly one PEM
# public key and nothing else, so a private key there still fails.
feed_key_dir='apps/mesh-node/openwrt/keys/apk/'
if grep -Ein '(^|/)(id_(rsa|dsa|ecdsa|ed25519)|\.env($|\.)|[^/]+\.(p12|pfx|jks|keystore|mobileprovision|provisionprofile|key|pem))$' \
  <<<"$(grep -Ev "^${feed_key_dir}[^/]+\.pem$" <<<"${tracked_paths}")"; then
  fail "tracked credential or signing material is forbidden"
fi
while IFS= read -r feed_key; do
  [ -n "${feed_key}" ] || continue
  if [ "$(sed -n '1p' "${feed_key}")" != '-----BEGIN PUBLIC KEY-----' ] \
    || [ "$(grep -c -- '-----BEGIN ' "${feed_key}")" != 1 ] \
    || [ "$(grep -c -- '-----END PUBLIC KEY-----' "${feed_key}")" != 1 ] \
    || [ "$(grep -Ec -- '-----END PUBLIC KEY-----$' <(tail -n 1 "${feed_key}"))" != 1 ] \
    || grep -qi 'PRIVATE' "${feed_key}"; then
    fail "${feed_key} must hold exactly one PEM public key (a private key is forbidden)"
  fi
done < <(grep -E "^${feed_key_dir}[^/]+\.pem$" <<<"${tracked_paths}")
if grep -En '\.(swift|xcodeproj|xcworkspace|xcframework|ipa|entitlements)(/|$)' <<<"${tracked_paths}"; then
  fail "iOS/Apple source and signing material belongs to the client repository"
fi
if git grep -nEI '(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|AIza[0-9A-Za-z_-]{35})' -- ':!*.md' ':!.github/workflows/ci.yml'; then
  fail "obvious credential pattern found in tracked source"
fi
# Public builds carry no preset routing modes, rule lists, ad-block or site plugins (docs/no-presets.md).
# Tests may still bring their own plugin text as a user would.
if git grep -nEI 'raw\.githubusercontent\.com/(Loyalsoldier|gaoyifan|blackmatrix7)|ios_rule_script|\b(BypassChina|GfwList|ReturnChina)\b|BUILTIN_(AD_BLOCK|BILIBILI)|builtin_(ad_block|bilibili)|bilibili_web_ad_block|networkcore\.adblock' -- ':!*.md' ':!docs' ':!**/tests/**' ':!.github/scripts/verify-repository-policy.sh'; then # neutral-terms: allow (removed names this guard rejects)
  fail "preset routing rules or a built-in plugin found in shipped source; see docs/no-presets.md"
fi
# The mesh module is a clean-room implementation (docs/architecture/mesh-module.md):
# the name of the product it interoperates with must not appear outside the
# historical archive. The name is stored encoded so this check does not carry it.
mesh_peer_name="$(printf '%s' 'ZWFzeXRpZXI=' | base64 -d)"
if git grep -nIiE "${mesh_peer_name:0:4}[ _-]?${mesh_peer_name:4}" -- ':!docs/archive'; then
  fail "third-party mesh product name found; see docs/architecture/mesh-module.md"
fi

declare -a fast_contracts=(
  $'^name: CI\t.github/workflows/ci.yml'
  $'^  changes:\t.github/workflows/ci.yml'
  $'^  policy-fast:\t.github/workflows/ci.yml'
  $'^  policy-full:\t.github/workflows/ci.yml'
  $'^  ci-summary:\t.github/workflows/ci.yml'
  $'^name: Release\t.github/workflows/release.yml'
  $'^  release-ci-gate:\t.github/workflows/release.yml'
  $'^  publish-eligibility-gate:\t.github/workflows/release.yml'
  $'当前阶段进入 P4 Client And Platform Integration\tREADME.md'
  $'当前阶段：P4 Client And Platform Integration\tROADMAP.md'
  $'当前阶段是 P4 Client And Platform Integration\tTODO.md'
  $'linux-artifact-release-state=confirmed-release-path\tdocs/manual-intervention.md'
)

for contract in "${fast_contracts[@]}"; do
  pattern="${contract%%$'\t'*}"
  path="${contract#*$'\t'}"
  grep -Eq -- "${pattern}" "${path}" || fail "missing fast contract '${pattern}' in ${path}"
done

if [[ "${mode}" == fast ]]; then
  echo "Repository policy fast checks passed."
  exit 0
fi

declare -a full_contracts=(
  $'persistent-subscription-catalog-source-contract=active\tdocs/architecture/subscription-catalog-persistence-source-contract.md'
  $'subscription-background-refresh-source-contract=active\tdocs/architecture/subscription-background-refresh-source-contract.md'
  $'subscription refresh start\tdocs/architecture/subscription-catalog-persistence-source-contract.md'
  $'added_node_count\tdocs/architecture/subscription-background-refresh-source-contract.md'
  $'subscription refresh schedule install\tdocs/architecture/subscription-background-refresh-source-contract.md'
  $'LinuxSubscriptionRefreshScheduleRequest\tcrates/platform-linux/src/systemd.rs'
  $'SubscriptionRefreshScheduleInstall\tapps/linux-cli/src/lib.rs'
  $'persistent-subscription-catalog-operation=add\tdocs/architecture/subscription-catalog-persistence-source-contract.md'
  $'persistent-subscription-catalog-update-operation=update\tdocs/architecture/subscription-catalog-persistence-source-contract.md'
  $'persistent-subscription-catalog-rollback-operation=rollback\tdocs/architecture/subscription-catalog-persistence-source-contract.md'
  $'CommandSubscriptionCatalogStore\tdocs/architecture/subscription-catalog-persistence-source-contract.md'
  $'Managed Foreground Session Status Source Contract\tdocs/architecture/managed-foreground-session-status-source-contract.md'
  $'Managed Foreground Session Event Source Contract\tdocs/architecture/managed-foreground-session-event-source-contract.md'
  $'Managed Foreground Session Log Source Contract\tdocs/architecture/managed-foreground-session-log-source-contract.md'
  $'Loopback Selector Switch\tdocs/architecture/linux-native-proxy-engine-start.md'
  $'MITM_CLI_COMMAND_GATE\tREADME.md'
  $'MITM_CERTIFICATE_LIFECYCLE_GATE\tREADME.md'
  $'MITM_BROWSER_CAPTURE_GATE\tREADME.md'
  $'MITM_HTTP_TLS_DATA_PLANE_GATE\tREADME.md'
  $'third-party-plugin-onboarding-status=active\tdocs/architecture/third-party-plugin-onboarding-process.md'
  $'linux-artifact-license-notice-status=confirmed\tdocs/manual-intervention.md'
)

for contract in "${full_contracts[@]}"; do
  pattern="${contract%%$'\t'*}"
  path="${contract#*$'\t'}"
  require_text "${pattern}" "${path}"
done

echo "Repository policy ${mode} checks passed."
