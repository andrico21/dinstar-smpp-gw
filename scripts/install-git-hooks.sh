#!/usr/bin/env bash
# scripts/install-git-hooks.sh - install the pre-push hook (plan §R17.1).
#
# The hook runs scripts/ci-local.sh --quick before every push.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HOOK="${ROOT}/.git/hooks/pre-push"

cat >"${HOOK}" <<'EOF'
#!/usr/bin/env bash
# pre-push: run the quick local CI gate (installed by scripts/install-git-hooks.sh).
set -euo pipefail
ROOT="$(git rev-parse --show-toplevel)"
"${ROOT}/scripts/ci-local.sh" --quick
EOF
chmod +x "${HOOK}"

echo "installed ${HOOK}"