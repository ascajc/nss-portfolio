#!/usr/bin/env bash
# Run one Wapiti scan against MY OWN Google Gruyere instance and save the
# report as HTML (to read) and JSON (for summarise_report.py).
#
# Usage (inside WSL, with the venv active):
#   ./run_scan.sh <gruyere-url> logged_out
#   ./run_scan.sh <gruyere-url> logged_in <username> <password>
#
# <gruyere-url> looks like https://google-gruyere.appspot.com/123456789/
# (it must end with a slash so the folder scope works).
# Use a throwaway Gruyere account only: Gruyere is insecure on purpose.

set -euo pipefail

TARGET="${1:?give the Gruyere URL}"
NAME="${2:?give a name, e.g. logged_out}"
USERNAME="${3:-}"
PASSWORD="${4:-}"
COOKIE=""

# Safety check: the lab only allows scanning a training app we have
# permission for. Refuse anything that isn't a Gruyere instance URL.
if [[ ! "$TARGET" =~ ^https://google-gruyere\.appspot\.com/[0-9]+/$ ]]; then
  echo "Refusing: $TARGET is not a Gruyere instance URL ending in /" >&2
  exit 1
fi

mkdir -p reports sessions

# Logged-in scan: log in once and keep the session cookie Gruyere sends back.
# Gruyere's login form uses GET, so the login is just one URL.
if [[ -n "$USERNAME" ]]; then
  COOKIE=$(curl -s -D - -o /dev/null -G "${TARGET}login" \
             --data-urlencode "uid=$USERNAME" --data-urlencode "pw=$PASSWORD" \
           | grep -i '^set-cookie: *GRUYERE=' | head -1 \
           | sed -E 's/^[Ss]et-[Cc]ookie: *(GRUYERE=[^;]*).*/\1/' | tr -d '\r')
  if [[ -z "$COOKIE" || "$COOKIE" == "GRUYERE=" ]]; then
    echo "Login failed: no GRUYERE cookie came back. Check the username and password." >&2
    exit 1
  fi
  echo "== Logged in as $USERNAME (session cookie received)"
fi

ARGS=(
  -u "$TARGET"
  --scope folder              # stay inside MY instance's folder, never other users' instances
  -x "${TARGET}quitserver"    # this page shuts the instance down
  -x "${TARGET}reset"         # this page wipes the instance's data
  -x "${TARGET}logout"        # stay logged in during the logged-in scan
  --tasks 4                   # 4 requests at a time (polite to a shared, free service)
  --max-scan-time 900         # stop after 15 minutes whatever happens
  --verify-ssl 1              # check Google's HTTPS certificate
  --store-session "sessions/$NAME"
  --no-bugreport              # don't send crash reports to the Wapiti developers
  -dr 1                       # include the attack HTTP request for each finding
)
if [[ -n "$COOKIE" ]]; then
  ARGS+=(-C "$COOKIE")        # send the login cookie with every request
fi

echo "== Scan '$NAME' of $TARGET (Wapiti $(wapiti --version 2>/dev/null | tail -1))"

# Run 1: crawl + attack, write the HTML report. --flush-session starts clean.
wapiti "${ARGS[@]}" --flush-session -f html -o "reports/$NAME.html"

# Run 2: same session, so nothing is crawled or attacked again; Wapiti just
# writes the stored results out again as JSON.
wapiti "${ARGS[@]}" -f json -o "reports/$NAME.json" -v 0

echo "== Done: reports/$NAME.html and reports/$NAME.json"
