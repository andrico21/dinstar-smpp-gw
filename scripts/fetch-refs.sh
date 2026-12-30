#!/usr/bin/env bash
# fetch-refs.sh - download the primary specifications (plan §R0.4) into
# docs/refs/ (gitignored), verify SHA-256 checksums, and extract every PDF
# to plain text with "=== PAGE n ===" markers using pdftotext (poppler).
#
# Idempotent: a file whose checksum already matches is not re-downloaded.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REFS_DIR="$REPO_ROOT/docs/refs"

mkdir -p "$REFS_DIR"

# ---------------------------------------------------------------------------
# Downloads
# ---------------------------------------------------------------------------

# fetch <name> <url> <sha256|->
# Downloads to a temp file, verifies the checksum (when given), then moves
# into place. Skips the download when the target already matches.
fetch() {
  local name="$1" url="$2" sha="$3"
  local dest="$REFS_DIR/$name"

  if [[ -f "$dest" ]]; then
    if [[ "$sha" == "-" ]]; then
      echo "ok (cached): $name"
      return 0
    fi
    local actual
    actual="$(sha256sum "$dest")"
    actual="${actual%% *}"
    if [[ "$actual" == "$sha" ]]; then
      echo "ok (cached): $name"
      return 0
    fi
  fi

  echo "fetching: $name"
  local tmp
  tmp="$(mktemp "$REFS_DIR/.${name}.XXXXXX")"
  curl --fail --location --silent --show-error --connect-timeout 30 --retry 3 --retry-delay 5 --output "$tmp" "$url"

  if [[ "$sha" != "-" ]]; then
    local actual
    actual="$(sha256sum "$tmp")"
    actual="${actual%% *}"
    if [[ "$actual" != "$sha" ]]; then
      rm -f "$tmp"
      echo "checksum mismatch: $name" >&2
      echo "  expected: $sha" >&2
      return 1
    fi
  fi

  mv "$tmp" "$dest"
}

# PDFs: name, URL, SHA-256 (plan §R0.4).
fetch "SMPP_v5.pdf" "https://smpp.org/SMPP_v5.pdf" \
  "42c0f77c05fd6f6f4ca2e4802825021c946315b312cea457ea14a1254ad0ba42"
fetch "SMPP_v3_4_Issue1_2.pdf" "https://smpp.org/SMPP_v3_4_Issue1_2.pdf" \
  "c29f4d7461ddca08fd58db1f716610a2b3f36f9c0f2620bf4f5ea9b698f0912b"
fetch "ts_123038v190000p.pdf" \
  "https://www.etsi.org/deliver/etsi_ts/123000_123099/123038/19.00.00_60/ts_123038v190000p.pdf" \
  "68c74cd0ef9233e4347e73104f1626ea9a1528b458afc4b129090bf8b4c40bc6"
fetch "ts_123040v190000p.pdf" \
  "https://www.etsi.org/deliver/etsi_ts/123000_123099/123040/19.00.00_60/ts_123040v190000p.pdf" \
  "5c467e4bfe8dbaf020f384cd407a208b3d38d96d640ef5cf6a8a100f29791eeb"
fetch "UC2000-VEVFVG_GSM-_LTE_VoIP_Gateway_User_Manual.pdf" \
  "https://dinstar.ar/wp-content/uploads/2024/01/UC2000-VEVFVG_GSM-_LTE_VoIP_Gateway_User_Manual.pdf" \
  "e32ecb01557998a2b3aa18c2b8bc24692b226a3c38a2d6bff928539246a81e4b"

# IETF RFCs (plan §R0.4; no checksums pinned - rfc-editor.org serves them).
for n in 3629 2781 3966 5424 5425 5426 6587 9325 9846 10024 9457; do
  fetch "rfc${n}.txt" "https://www.rfc-editor.org/rfc/rfc${n}.txt" "-"
done

# ---------------------------------------------------------------------------
# PDF -> text extraction with "=== PAGE n ===" markers
# ---------------------------------------------------------------------------

for tool in pdftotext pdfinfo awk; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "$tool is missing: the PDFs are not extracted (poppler-utils provides pdftotext and pdfinfo)" >&2
    exit 1
  fi
done

shopt -s nullglob
pdfs=("$REFS_DIR"/*.pdf)
shopt -u nullglob

# The extraction writes to a temp file first; remove it on every exit path,
# so a failing pdftotext or awk leaves nothing behind in docs/refs/.
extract_tmp=""
trap 'rm -f "$extract_tmp"' EXIT

for pdf in "${pdfs[@]}"; do
  out="${pdf%.pdf}.txt"
  extract_tmp="$(mktemp "$REFS_DIR/.extract.XXXXXX")"
  # pdftotext ends every page with a form feed.
  pdftotext -enc UTF-8 "$pdf" - |
    awk 'BEGIN { RS = "\f" } { printf "=== PAGE %d ===\n%s\n", NR, $0 }' >"$extract_tmp"
  mv "$extract_tmp" "$out"
  extract_tmp=""
  # pdfinfo reads the page count from the PDF itself, independently of the
  # extracted text.
  pages="$(pdfinfo "$pdf" | awk '/^Pages:/ { print $2 }')"
  echo "extracted: $(basename "$pdf") -> $(basename "$out") ($pages pages)"
done

echo "done: references in $REFS_DIR"
