#!/usr/bin/env bash
#
# Renders docs/diagrams/*.mmd to docs/images/*.png with mermaid-cli (README 20.10).
#
#   docs/diagrams/render.sh
#
# Needs Node.js (npx) and a Chrome/Chromium: puppeteer's bundled browser is not downloaded,
# set CHROME to the browser binary if it is not /usr/bin/google-chrome.

set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${DIR}/../images"
CHROME="${CHROME:-/usr/bin/google-chrome}"
command -v npx >/dev/null || { echo "npx not found (install Node.js)" >&2; exit 1; }
[[ -x "${CHROME}" ]] || { echo "No browser at ${CHROME}: set CHROME=/path/to/chrome" >&2; exit 1; }

config="$(mktemp --suffix=.json)"
trap 'rm -f "${config}"' EXIT
printf '{"executablePath": "%s", "args": ["--no-sandbox", "--headless=new"]}\n' "${CHROME}" > "${config}"

for src in "${DIR}"/*.mmd; do
  png="${OUT}/$(basename "${src%.mmd}").png"
  echo ">> ${src#"${DIR}/"} -> ${png#"${DIR}/../"}"
  PUPPETEER_SKIP_DOWNLOAD=true npx -y @mermaid-js/mermaid-cli@11 \
    -i "${src}" -o "${png}" -p "${config}" -b white -s 2 -w 1400
done
