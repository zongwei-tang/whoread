#!/bin/bash
# CI only: installs WhoRead with scripts/install.sh on a GitHub macOS runner (passwordless sudo) and
# checks that the installed pieces work together through the real launchd and XPC: the daemon runs,
# the pinned CLI and app reach it, the recorded history needs root or the app, a re-signed copy of
# the CLI is refused, and, where the runner lets eslogger run, the M2 acceptance
# (scripts/acceptance-m2.sh on the test vault). Then it uninstalls with scripts/uninstall.sh and checks
# that nothing is left.
#
# Never run it on your own Mac: it replaces, then removes, an installed WhoRead and its history.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
if [ "${CI:-}" != true ] && [ "${WHOREAD_CI_INSTALL:-}" != 1 ]; then
  echo "CI only: it replaces and removes an installed WhoRead (WHOREAD_CI_INSTALL=1 runs it anyway)"
  exit 64
fi
sudo -n true 2>/dev/null || { echo "needs passwordless sudo"; exit 1; }
PASS=0; FAIL=0; SKIP=0
ok()   { echo "PASS  $*"; PASS=$((PASS + 1)); }
bad()  { echo "FAIL  $*"; FAIL=$((FAIL + 1)); }
skip() { echo "SKIP  $*"; SKIP=$((SKIP + 1)); }
indent() { sed 's/^/      /'; }
T="$(mktemp -d "${TMPDIR:-/tmp}/wr-install.XXXXXX")"
WR=/usr/local/bin/whoread
APP=/Applications/WhoRead.app
APPBIN="$APP/Contents/MacOS/WhoRead"

echo "== runner preparation"
# The installer refuses /usr/local folders that someone other than root could change (launchd runs
# the daemon from there as root). Runner images give some of them to the runner account; this
# throwaway machine gets them back to root, as on a normal Mac.
for d in /usr/local /usr/local/bin /usr/local/libexec; do
  [ -d "$d" ] || continue
  # ls -e is how macOS shows a folder's ACL: stat has no format for it.
  # shellcheck disable=SC2010
  if [ "$(stat -f %u "$d")" != 0 ] || [ $((8#$(stat -f %Lp "$d") & 8#022)) -ne 0 ] || ls -led "$d" | grep -q ' allow '; then
    echo "      $d: owner uid $(stat -f %u "$d"), mode $(stat -f %Lp "$d"): giving it to root"
    sudo chown root:wheel "$d" && sudo chmod go-w "$d" && sudo chmod -N "$d" 2>/dev/null || true
  fi
done

# WHOREAD_CI_PKG=PATH: install that WhoRead.pkg (scripts/release/make-pkg.sh) with installer(8) instead,
# and remove it with the uninstaller it installs.
PKG="${WHOREAD_CI_PKG:-}"
if [ -n "$PKG" ]; then
  echo "== install ($(basename "$PKG") with installer)"
  if pkgutil --check-signature "$PKG" > "$T/pkgsig.txt" 2>&1; then
    ok "the package is signed"; grep -E 'Status:|Developer ID|Notarization' "$T/pkgsig.txt" | indent
  else
    skip "the package is not signed (no signing secrets on this run)"
  fi
  # Install it the way a user does after downloading it: a copy with the quarantine flag a browser sets
  # (the README's Terminal route). What Gatekeeper would say about double-clicking it is shown.
  cp "$PKG" "$T/" && PKG="$T/$(basename "$PKG")"
  if xattr -w com.apple.quarantine "0083;$(printf %x "$(date +%s)");Safari;" "$PKG" \
      && xattr -p com.apple.quarantine "$PKG" > /dev/null 2>&1; then
    ok "the package carries the quarantine flag of a download"
  else
    bad "could not set the quarantine flag on the package"
  fi
  spctl --assess --type install --verbose=2 "$PKG" > "$T/spctl.txt" 2>&1
  echo "      Gatekeeper on double-click (exit $?): $(tr '\n' ' ' < "$T/spctl.txt")"
  # shellcheck disable=SC2024
  if sudo installer -pkg "$PKG" -target / > "$T/install.log" 2>&1; then ok "installer -pkg"; else bad "installer -pkg failed"; fi
  tail -25 "$T/install.log" | indent
  [ -x /usr/local/libexec/whoread-uninstall ] && ok "the uninstaller is installed" || bad "no /usr/local/libexec/whoread-uninstall"
  team="$(codesign -dv /usr/local/libexec/whoreadd 2>&1 | sed -n 's/^TeamIdentifier=//p')"
  if grep -q 'Developer ID' "$T/pkgsig.txt" 2>/dev/null; then
    [ -n "$team" ] && [ "$team" != "not set" ] && ok "whoreadd keeps its Developer ID signature (team $team)" \
      || bad "whoreadd lost its Developer ID signature"
  fi
  for _ in $(seq 60); do "$WR" status >/dev/null 2>&1 && break; sleep 0.5; done
else
  echo "== install (scripts/install.sh --no-wait --no-open)"
  if "$ROOT/scripts/install.sh" --no-wait --no-open > "$T/install.log" 2>&1; then
    ok "scripts/install.sh"
  else
    bad "scripts/install.sh failed"
  fi
  tail -25 "$T/install.log" | indent
fi

# The reports below go to this user's temporary folder: written by this shell, not by sudo, on purpose.
# shellcheck disable=SC2024
if sudo launchctl print system/com.whoread.daemon > "$T/launchd.txt" 2>&1 && grep -q 'state = running' "$T/launchd.txt"; then
  ok "launchd runs com.whoread.daemon"
else
  bad "the launchd job is not running"
  head -30 "$T/launchd.txt" | indent
  sudo tail -30 /Library/Logs/WhoRead/whoreadd.log 2>/dev/null | indent
fi
if [ -L "$WR" ] && [ "$(readlink "$WR")" = "$APP/Contents/Helpers/whoread" ]; then
  ok "/usr/local/bin/whoread links to the CLI in the app"
else
  bad "/usr/local/bin/whoread is not the link into the app"
fi
if [ "$(stat -f %u "$APP")" = 0 ] && ! find "$APP" \( -perm -020 -o -perm -002 \) -print | grep -q .; then
  ok "the app is owned by root and writable by no one else"
else
  bad "the app in /Applications can be changed by others"
fi

echo "== the CLI and the app over XPC"
if out="$("$WR" status 2>&1)"; then ok "the user's CLI reaches the daemon"; else bad "whoread status as the user failed"; fi
printf '%s\n' "$out" | indent
if out="$("$WR" events --limit 1 2>&1)"; then
  bad "the user's CLI could read the recorded history"
else
  case "$out" in
    *"needs root"*) ok "the user's CLI may not read the recorded history (needs sudo)" ;;
    *) bad "whoread events as the user failed for another reason: $out" ;;
  esac
fi
if out="$(sudo "$WR" events --limit 1 --json 2>&1)"; then ok "sudo whoread events"; else bad "sudo whoread events: $out"; fi
if out="$("$APPBIN" --self-check 2>&1)"; then rc=0; else rc=$?; fi
printf '%s\n' "$out" | indent
[ "$rc" -eq 0 ] && ok "app self-check: reachable and recognised as the WhoRead app" || bad "app self-check exited $rc"
cp "$APP/Contents/Helpers/whoread" "$T/other-cli"
codesign --force --sign - --identifier com.example.other "$T/other-cli" 2>/dev/null
if out="$("$T/other-cli" status 2>&1)"; then
  bad "a re-signed copy of the CLI was served: $out"
else
  ok "a re-signed copy of the CLI is refused"
fi

echo "== monitoring (eslogger)"
if "$WR" status --json 2>/dev/null | grep -Eq '"sourceRunning" *: *true'; then
  ok "eslogger runs under the daemon"
  "$ROOT/scripts/create-test-vault.sh" > /dev/null 2>&1 || true
  # Hosted runners are shared and loaded; the 2 s product bound is checked on real machines.
  # shellcheck disable=SC2024
  sudo WHOREAD_LATENCY_LIMIT="${WHOREAD_LATENCY_LIMIT:-10}" "$ROOT/scripts/acceptance-m2.sh" > "$T/m2.log" 2>&1
  indent < "$T/m2.log" | tail -30
  passed="$(sed -n -E 's/^([0-9]+) passed, ([0-9]+) failed.*/\1 \2/p' "$T/m2.log" | tail -1)"
  if [ -z "$passed" ]; then
    bad "acceptance-m2 did not finish"
  elif [ "${passed#* }" != 0 ]; then
    bad "acceptance-m2: ${passed#* } failed"
  else
    ok "acceptance-m2: ${passed% *} passed"
    grep -q '^INCOMPLETE' "$T/m2.log" && skip "Spotlight folding not seen on this runner"
  fi
else
  skip "eslogger does not run on this runner (no Full Disk Access for the daemon):"
  "$WR" status 2>&1 | grep -E 'source:|hint:' | indent
fi

echo "== uninstall (scripts/uninstall.sh --purge)"
# What install.sh's live check leaves in the test vault (it is skipped above, --no-wait): --purge
# removes it, and only it.
VAULT="$HOME/WhoReadTestVault"
mkdir -p "$VAULT/notes" && echo "WhoRead install check: not a secret" > "$VAULT/notes/install-check.txt"
kept=""; [ -f "$VAULT/notes/todo.txt" ] && kept="$VAULT/notes/todo.txt"
# What scripts/uninstall.sh runs first: the app takes back its login item and exits at once.
"$APPBIN" --unregister-login-item > "$T/unregister.log" 2>&1 &
pid=$!
for _ in $(seq 40); do kill -0 "$pid" 2>/dev/null || break; sleep 0.25; done
if kill -0 "$pid" 2>/dev/null; then
  kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
  bad "the app's --unregister-login-item did not exit within 10 s"
elif wait "$pid"; then
  ok "the app's --unregister-login-item exits 0"
else
  bad "the app's --unregister-login-item failed"; indent < "$T/unregister.log"
fi
if [ -n "$PKG" ]; then
  rm -f "$VAULT/notes/install-check.txt"; rmdir "$VAULT/notes" "$VAULT" 2>/dev/null || true
  # shellcheck disable=SC2024
  if sudo /usr/local/libexec/whoread-uninstall --purge > "$T/uninstall.log" 2>&1; then ok "whoread-uninstall --purge"; else bad "uninstall failed"; fi
elif "$ROOT/scripts/uninstall.sh" --purge > "$T/uninstall.log" 2>&1; then ok "scripts/uninstall.sh --purge"; else bad "uninstall failed"; fi
indent < "$T/uninstall.log"
if sudo launchctl print system/com.whoread.daemon > /dev/null 2>&1; then bad "the launchd job is still loaded"; else ok "launchd job removed"; fi
for p in "$APP" "$WR" /usr/local/libexec/whoreadd "/Library/Application Support/WhoRead" \
         /Library/LaunchDaemons/com.whoread.daemon.plist /Library/Logs/WhoRead /usr/local/libexec/whoread-uninstall; do
  if [ -e "$p" ] || [ -L "$p" ]; then bad "left behind: $p"; else ok "removed: $p"; fi
done
if [ -e "$VAULT/notes/install-check.txt" ]; then bad "left behind: the live check's file in the test vault"; else ok "removed: the live check's file in the test vault"; fi
if [ -n "$kept" ]; then
  [ -f "$kept" ] && ok "the acceptance scripts' fake files in the test vault are kept" || bad "--purge removed $kept"
fi
rm -rf "$T"
echo "$PASS passed, $FAIL failed, $SKIP skipped"
[ "$FAIL" -eq 0 ]
