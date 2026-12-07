#!/bin/sh
# One-command installer of the intranet mesh node for macOS.
#
#   install-macos.sh --binary-url URL --binary-sha256 HEX
#                    [--profile-url URL --profile-sha256 HEX]
#                    [--config FILE] [--address CIDR] [--allow-unencrypted]
#                    [--accept-confirmations] [--dry-run] [--discard-previous]
#   install-macos.sh --uninstall [--purge]
#
# The panel generates the command with the exact URLs and SHA-256 values,
# so every download is checked before it runs. The node runs as a launchd
# system daemon. With a takeover profile the script imports the existing
# installation and only takes it over when this build can run the node; if
# our daemon fails to start, the takeover is rolled back. Running it again
# upgrades: a daemon that is loaded is stopped first, the old program,
# configuration and daemon definition are kept until the new version runs, and
# put back (and the old daemon loaded again) if it does not. See
# docs/deploy/mesh-node.md.
#
# /etc, /var and /tmp are links on macOS, and the program refuses state
# directories reached through a link, so everything lives under /Library,
# the program too: /usr/local/bin may belong to a user (a per-user package
# manager), who could then replace what root runs.

set -eu

HOME_DIR=/Library/AnixOps/mesh
PREFIX="$HOME_DIR/bin"
BIN="$PREFIX/anixops-mesh"
STATE="$HOME_DIR/state"
CONFIG="$HOME_DIR/mesh.json"
PROFILE="$HOME_DIR/takeover-profile.json"
LABEL=com.anixops.mesh
PLIST="/Library/LaunchDaemons/$LABEL.plist"
LOG=/Library/Logs/anixops-mesh.log

binary_url=""
binary_sha256=""
profile_url=""
profile_sha256=""
config=""
address=""
allow_unencrypted=0
accept_confirmations=0
dry_run=0
uninstall=0
purge=0
discard_previous=0

log() { printf '%s\n' "anixops-mesh: $*" >&2; }
die() { log "$*"; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --binary-url) binary_url="${2:?}"; shift 2 ;;
    --binary-sha256) binary_sha256="${2:?}"; shift 2 ;;
    --profile-url) profile_url="${2:?}"; shift 2 ;;
    --profile-sha256) profile_sha256="${2:?}"; shift 2 ;;
    --config) config="${2:?}"; shift 2 ;;
    --address) address="${2:?}"; shift 2 ;;
    --allow-unencrypted) allow_unencrypted=1; shift ;;
    --accept-confirmations) accept_confirmations=1; shift ;;
    --dry-run) dry_run=1; shift ;;
    --uninstall) uninstall=1; shift ;;
    --purge) purge=1; shift ;;
    --discard-previous) discard_previous=1; shift ;;
    *) die "unknown option $1" ;;
  esac
done

[ "$(uname -s)" = Darwin ] || die "this installer is for macOS"
[ "$(id -u)" -eq 0 ] || die "run as root (sudo)"

stop_ours() {
  launchctl bootout "system/$LABEL" >/dev/null 2>&1 || true
}

if [ "$uninstall" -eq 1 ]; then
  stop_ours
  rm -f "$PLIST"
  # Put back the forwarding and pf rules a node that died left.
  if [ -x "$BIN" ]; then
    "$BIN" restore-host >/dev/null \
      || log "warning: host changes could not be restored; run '$BIN restore-host' as root"
  fi
  if [ -x "$BIN" ] && [ -f "$STATE/takeover/takeover.json" ]; then
    log "restoring the programs that were taken over"
    "$BIN" rollback --state-dir "$STATE/takeover" --report "$STATE/rollback-report.json" >/dev/null \
      || die "rollback incomplete; see $STATE/rollback-report.json"
  fi
  # The program goes last: restore-host and rollback need it.
  rm -f "$BIN"
  rmdir "$PREFIX" 2>/dev/null || true
  if [ "$purge" -eq 1 ]; then
    rm -rf "$HOME_DIR" "$LOG"
    log "removed the daemon, the program, the configuration and the state"
  else
    log "removed the daemon and the program; configuration and state kept in $HOME_DIR (--purge removes them)"
  fi
  exit 0
fi
[ "$purge" -eq 0 ] || die "--purge goes with --uninstall"

# Left by a run that could not put everything back: the only copy of the old
# program and configuration. Never deleted without being asked.
PREV="$STATE/previous"
if [ -e "$PREV" ] || [ -L "$PREV" ]; then
  if [ "$discard_previous" -ne 1 ]; then
    die "$PREV exists: an earlier run left the previous installation there. Restore from it (program, mesh.json, takeover-profile.json, daemon definition), or rerun with --discard-previous to delete it. Nothing was changed."
  fi
fi

if [ -z "$binary_url" ] || [ -z "$binary_sha256" ]; then
  die "--binary-url and --binary-sha256 are required"
fi
if [ -n "$profile_url" ] && [ -z "$profile_sha256" ]; then
  die "--profile-sha256 is required with --profile-url"
fi

case "$(uname -m)" in
  x86_64 | arm64) ;;
  *) die "unsupported architecture $(uname -m)" ;;
esac

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT INT TERM

fetch() {
  case "$1" in https://*) ;; *) die "only https downloads are allowed" ;; esac
  curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 -o "$2" "$1"
}

verify() {
  actual="$(shasum -a 256 "$1" | cut -d' ' -f1)"
  expected="$(printf '%s' "$2" | tr 'A-F' 'a-f')"
  [ "$actual" = "$expected" ] || die "checksum mismatch for $3"
}

log "downloading the program"
fetch "$binary_url" "$work/anixops-mesh"
verify "$work/anixops-mesh" "$binary_sha256" "the program"
chmod 0755 "$work/anixops-mesh"
"$work/anixops-mesh" capabilities >"$work/capabilities.json" || die "the downloaded program does not run here"
can_run=0
grep -q '"run"' "$work/capabilities.json" && can_run=1

# Owned by root and closed to others all the way down: the program checks.
for dir in /Library/AnixOps "$HOME_DIR" "$PREFIX" "$STATE" "$LOG"; do
  [ ! -L "$dir" ] || die "$dir is a link; remove it and run again"
done
install -d -o root -g wheel -m 0755 /Library/AnixOps
install -d -o root -g wheel -m 0700 "$HOME_DIR" "$STATE"
install -d -o root -g wheel -m 0755 "$PREFIX"

imported=""
if [ -n "$profile_url" ]; then
  log "downloading the takeover profile"
  fetch "$profile_url" "$work/profile.json"
  verify "$work/profile.json" "$profile_sha256" "the takeover profile"
  set -- import --profile "$work/profile.json" --out-dir "$work/imported" --report "$work/import-report.json"
  [ -n "$address" ] && set -- "$@" --address "$address"
  [ "$allow_unencrypted" -eq 1 ] && set -- "$@" --allow-unencrypted
  status=0
  "$work/anixops-mesh" "$@" >/dev/null || status=$?
  install -m 0600 "$work/import-report.json" "$STATE/import-report.json"
  case "$status" in
    0) ;;
    3) log "no existing installation found" ;;
    5)
      if [ "$accept_confirmations" -ne 1 ]; then
        die "the import needs confirmation; review $STATE/import-report.json, then rerun with --accept-confirmations"
      fi
      ;;
    6) die "this machine cannot be migrated automatically; see $STATE/import-report.json" ;;
    *) die "the import failed ($status); see $STATE/import-report.json" ;;
  esac
  if [ "$status" -ne 3 ]; then
    count="$(find "$work/imported" -maxdepth 1 -name '*.json' -type f | wc -l | tr -d ' ')"
    [ "$count" -eq 1 ] || die "found $count networks on this machine; one node per network is not supported yet"
    imported="$(find "$work/imported" -maxdepth 1 -name '*.json' -type f)"
  fi
fi

if [ -n "$config" ] && [ -n "$imported" ]; then
  die "--config and an imported configuration are both present; give one"
fi
source_config="${config:-$imported}"
[ -n "$source_config" ] || [ -f "$CONFIG" ] || die "no configuration: pass --config or a takeover profile"

# The takeover's own checks, before anything is installed: a process it
# could not put back on rollback refuses the takeover.
if [ -n "$profile_url" ] && [ "$can_run" -eq 1 ]; then
  if ! "$work/anixops-mesh" takeover --profile "$work/profile.json" --state-dir "$STATE/takeover" \
    --dry-run --report "$work/takeover-check.json" >/dev/null; then
    install -m 0600 "$work/takeover-check.json" "$STATE/takeover-check.json"
    die "the takeover would be refused; see $STATE/takeover-check.json"
  fi
fi

if [ "$dry_run" -eq 1 ]; then
  log "dry run: checks passed; nothing was changed"
  [ -n "$profile_url" ] && "$work/anixops-mesh" takeover --profile "$work/profile.json" --state-dir "$STATE/takeover" --dry-run
  exit 0
fi

new_version="$("$work/anixops-mesh" version)" || die "the downloaded program does not report its version"

loaded() { launchctl print "system/$LABEL" >/dev/null 2>&1; }
running() { launchctl print "system/$LABEL" 2>/dev/null | grep -q 'state = running'; }
daemon_pid() {
  launchctl print "system/$LABEL" 2>/dev/null | sed -n 's/^[[:space:]]*pid = \([0-9][0-9]*\)$/\1/p' | head -n 1
}

# bootout returns before the daemon is gone; bootstrap fails while the label
# is still loaded. The node may take about 43 s to undo its host changes;
# ExitTimeOut in the plist is 60, so wait a little longer than that.
unload() {
  stop_ours
  waited=0
  while loaded; do
    waited=$((waited + 1))
    [ "$waited" -le 75 ] || return 1
    sleep 1
  done
}

# Kept until the new version runs (0700, root only; it holds the old
# configuration).
was_loaded=0
takeover_done=0
takeover_kept=0
no_start=0
rm -rf "$PREV"
install -d -o root -g wheel -m 0700 "$PREV"
[ -d "$PREV" ] && [ ! -L "$PREV" ] || die "$PREV is not a directory"
loaded && was_loaded=1
for pair in "bin:$BIN" "config:$CONFIG" "profile:$PROFILE" "plist:$PLIST"; do
  if [ -f "${pair#*:}" ]; then
    cp -p "${pair#*:}" "$PREV/${pair%%:*}"
  fi
done

# What a failed run put in place is removed again, and what was there before
# comes back: files, daemon definition and, if it was loaded, the old daemon.
put_back() {
  if [ -f "$PREV/$1" ]; then
    cp -p "$PREV/$1" "$2.anixops-new" && mv -f "$2.anixops-new" "$2"
  else
    rm -f "$2"
  fi
}

restore_previous() {
  unload || log "warning: the new daemon could not be unloaded"
  rollback_failed=0
  # Only a takeover this run performed is undone; an earlier one stays.
  if [ "$takeover_done" -eq 1 ]; then
    "$BIN" rollback --state-dir "$STATE/takeover" --report "$STATE/rollback-report.json" >/dev/null \
      || rollback_failed=1
  fi
  put_back bin "$BIN"
  put_back config "$CONFIG"
  put_back profile "$PROFILE"
  put_back plist "$PLIST"
  if [ "$no_start" -eq 1 ] && [ -f "$PREV/bin" ]; then
    # Disabled too: RunAtLoad would start the old node at the next boot,
    # beside the half-undone takeover.
    if launchctl disable "system/$LABEL" >/dev/null 2>&1; then
      restore_result="the previous files and daemon definition were restored, but nothing was loaded, the daemon is stopped and autostart at boot was turned off"
    else
      restore_result="the previous files and daemon definition were restored, but nothing was loaded and the daemon is stopped; turning off autostart at boot FAILED, so run launchctl disable system/$LABEL by hand now, before the next reboot"
    fi
  elif [ "$was_loaded" -eq 1 ]; then
    launchctl enable "system/$LABEL" >/dev/null 2>&1 || true
    launchctl bootstrap system "$PLIST" >/dev/null 2>&1 || true
    sleep 3
    if running; then
      restore_result="the previous version was restored and is running again"
    else
      restore_result="the previous files were restored but the previous daemon did not start; see $LOG"
    fi
  elif [ -f "$PREV/bin" ]; then
    restore_result="the previous files were restored; the daemon had not been loaded and was left unloaded"
  else
    restore_result="the files and the daemon this run created were removed"
  fi
  if [ "$rollback_failed" -eq 1 ]; then
    restore_result="$restore_result; the takeover rollback is incomplete, see $STATE/rollback-report.json"
  fi
  if [ "$takeover_kept" -eq 1 ]; then
    restore_result="$restore_result; an earlier takeover was kept (not rolled back)"
  fi
  rm -rf "$PREV"
}

# Steps the takeover record still holds, that is, not rolled back. The record
# is pretty-printed JSON with an empty list as "steps": []; a record that
# cannot be read counts as holding steps.
TAKEOVER_RECORD="$STATE/takeover/takeover.json"
takeover_pending() {
  [ -f "$TAKEOVER_RECORD" ] || return 1
  ! grep -Eq '"steps"[[:space:]]*:[[:space:]]*\[[[:space:]]*\]' "$TAKEOVER_RECORD"
}

# A loaded daemon is stopped before its files change; the new daemon is
# bootstrapped below, which fails while the old label is loaded.
if [ "$can_run" -eq 1 ] && [ "$was_loaded" -eq 1 ]; then
  log "stopping the running daemon"
  if ! unload; then
    launchctl bootstrap system "$PLIST" >/dev/null 2>&1 || true
    rm -rf "$PREV"
    die "the running daemon did not stop; nothing was changed"
  fi
fi

install -o root -g wheel -m 0755 "$work/anixops-mesh" "$BIN"
[ -n "$profile_url" ] && install -m 0600 "$work/profile.json" "$PROFILE"
[ -n "$source_config" ] && install -m 0600 "$source_config" "$CONFIG"

if [ "$can_run" -ne 1 ]; then
  rm -rf "$PREV"
  log "installed the program and the configuration; this build cannot run the node yet, so nothing was taken over or started"
  exit 0
fi

# Restarted after a failure, not after a clean exit; launchd waits its
# throttle interval between starts. ExitTimeOut: the node undoes its host
# changes on SIGTERM, which takes up to about 43 s (launchd's default is 20 s
# before SIGKILL). Umask 63 is 077. The log is for the
# administrators only (below), like the state.
cat >"$work/daemon.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>$LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <string>$BIN</string>
    <string>run</string>
    <string>--config</string>
    <string>$CONFIG</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>ExitTimeOut</key>
  <integer>60</integer>
  <key>Umask</key>
  <integer>63</integer>
  <key>StandardErrorPath</key>
  <string>$LOG</string>
</dict>
</plist>
EOF
if ! plutil -lint "$work/daemon.plist" >/dev/null; then
  restore_previous
  die "the daemon definition is invalid; $restore_result"
fi
touch "$LOG"
chown root:admin "$LOG"
chmod 0640 "$LOG"
install -o root -g wheel -m 0644 "$work/daemon.plist" "$PLIST"

if [ -n "$profile_url" ]; then
  log "taking over the existing installation"
  # takeover continues an existing record; only a takeover that starts from an
  # empty record and adds steps is this run's to undo.
  pending_before=0
  takeover_pending && pending_before=1
  status=0
  "$BIN" takeover --profile "$PROFILE" --state-dir "$STATE/takeover" --report "$STATE/takeover-report.json" >/dev/null \
    || status=$?
  case "$status" in
    0)
      if [ "$pending_before" -eq 1 ]; then
        takeover_kept=1
      elif takeover_pending; then
        takeover_done=1
      fi
      ;;
    7)
      # Not loaded: the takeover is half undone, and the old node must not
      # run beside the programs it took over before the operator finishes.
      no_start=1
      restore_previous
      die "takeover failed and could not be fully undone; $restore_result; finish the rollback as the report $STATE/takeover-report.json says (then run: $BIN rollback --state-dir $STATE/takeover); afterwards re-enable autostart and load the daemon: launchctl enable system/$LABEL && launchctl bootstrap system $PLIST"
      ;;
    *)
      restore_previous
      die "takeover failed or was refused; nothing it changed is left changed, and $restore_result; see $STATE/takeover-report.json"
      ;;
  esac
fi

started=0
launchctl enable "system/$LABEL" >/dev/null 2>&1 || true
launchctl bootstrap system "$PLIST" >/dev/null 2>&1 && started=1
sleep 5
running || started=0
if [ "$started" -eq 1 ]; then
  # Still the same process after a moment: not a start that fails over and over.
  first_pid="$(daemon_pid)"
  sleep 2
  [ -n "$first_pid" ] && [ "$first_pid" = "$(daemon_pid)" ] \
    && [ "$("$BIN" version 2>/dev/null)" = "$new_version" ] || started=0
fi

if [ "$started" -ne 1 ]; then
  log "the node did not start with the new program; restoring the previous installation"
  restore_previous
  die "installation failed: $restore_result; see $LOG"
fi
rm -rf "$PREV"
log "installed and running version $new_version"
