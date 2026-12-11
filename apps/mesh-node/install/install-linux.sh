#!/bin/sh
# One-command installer of the intranet mesh node for Linux.
#
#   install-linux.sh --binary-url URL --binary-sha256 HEX
#                    [--profile-url URL --profile-sha256 HEX]
#                    [--config FILE] [--address CIDR] [--allow-unencrypted]
#                    [--accept-confirmations] [--dry-run] [--discard-previous]
#   install-linux.sh --uninstall [--purge]
#
# The panel generates the command with the exact URLs and SHA-256 values,
# so every download is checked before it runs. With a takeover profile the
# script imports the existing installation and only takes it over when this
# build can run the node; if our service fails to start, the takeover is
# rolled back. Running it again upgrades: the old program, configuration and
# service definition are kept until the new version runs, and put back (and the
# old service restarted) if it does not. See docs/deploy/mesh-node.md.

set -eu

PREFIX=/usr/local/bin
BIN="$PREFIX/anixops-mesh"
ETC=/etc/anixops-mesh
STATE=/var/lib/anixops-mesh
CONFIG="$ETC/mesh.json"
PROFILE="$ETC/takeover-profile.json"
UNIT=/etc/systemd/system/anixops-mesh.service
OPENRC=/etc/init.d/anixops-mesh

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

[ "$(uname -s)" = Linux ] || die "this installer is for Linux"
[ "$(id -u)" -eq 0 ] || die "run as root"

has() { command -v "$1" >/dev/null 2>&1; }

if [ -d /run/systemd/system ]; then
  manager=systemd
elif has openrc-run || [ -x /sbin/openrc-run ]; then
  manager=openrc
else
  die "no supported service manager (systemd or OpenRC)"
fi

if [ "$manager" = systemd ]; then
  SERVICE_DEF="$UNIT"
else
  SERVICE_DEF="$OPENRC"
fi

stop_ours() {
  if [ "$manager" = systemd ]; then
    systemctl disable --now anixops-mesh.service >/dev/null 2>&1 || true
  else
    rc-service anixops-mesh stop >/dev/null 2>&1 || true
    rc-update del anixops-mesh default >/dev/null 2>&1 || true
  fi
}

if [ "$uninstall" -eq 1 ]; then
  stop_ours
  rm -f "$UNIT" "$OPENRC"
  [ "$manager" = systemd ] && systemctl daemon-reload
  # Put back the forwarding and nftables rules a node that died left; the
  # service is stopped, so the host lock is free.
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
  if [ "$purge" -eq 1 ]; then
    rm -rf "$ETC" "$STATE"
    log "removed the service, the program, the configuration and the state"
  else
    log "removed the service and the program; configuration kept in $ETC and $STATE (--purge removes them)"
  fi
  exit 0
fi
[ "$purge" -eq 0 ] || die "--purge goes with --uninstall"

# Left by a run that could not put everything back: the only copy of the old
# program and configuration. Never deleted without being asked.
PREV="$STATE/previous"
if [ -e "$PREV" ] || [ -L "$PREV" ]; then
  if [ "$discard_previous" -ne 1 ]; then
    die "$PREV exists: an earlier run left the previous installation there. Restore from it (program, mesh.json, takeover-profile.json, service definition), or rerun with --discard-previous to delete it. Nothing was changed."
  fi
fi

if [ -z "$binary_url" ] || [ -z "$binary_sha256" ]; then
  die "--binary-url and --binary-sha256 are required"
fi
if [ -n "$profile_url" ] && [ -z "$profile_sha256" ]; then
  die "--profile-sha256 is required with --profile-url"
fi

case "$(uname -m)" in
  x86_64 | amd64 | aarch64 | arm64) ;;
  *) die "unsupported architecture $(uname -m)" ;;
esac

# A previous node may have recorded host state in either runtime root.
for legacy_marker in /run/anixops-mesh-bridge-active /var/run/anixops-mesh-bridge-active; do
  if [ -e "$legacy_marker" ] || [ -L "$legacy_marker" ]; then
    die "legacy active marker $legacy_marker; stop the old node and follow docs/manual-intervention.md#旧式主机锁与活动标记清理运维 to recover with v0.5.2 before installing"
  fi
done

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT INT TERM

fetch() {
  if has curl; then
    curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 -o "$2" "$1"
  elif has wget; then
    case "$1" in https://*) ;; *) die "only https downloads are allowed" ;; esac
    # GNU wget can refuse a redirect to plain http; BusyBox wget has no such
    # switch, and the checksum check below still rejects whatever it fetched.
    if wget --help 2>&1 | grep -q -- '--https-only'; then
      wget -q --https-only -O "$2" "$1"
    else
      wget -q -O "$2" "$1"
    fi
  else
    die "curl or wget is required"
  fi
}

verify() {
  actual="$(sha256sum "$1" | cut -d' ' -f1)"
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

install -d -m 0700 "$ETC" "$STATE"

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

is_running() {
  if [ "$manager" = systemd ]; then
    systemctl is-active --quiet anixops-mesh.service
  else
    rc-service anixops-mesh status >/dev/null 2>&1
  fi
}

main_pid() {
  if [ "$manager" = systemd ]; then
    systemctl show -p MainPID anixops-mesh.service 2>/dev/null | cut -d= -f2
  else
    head -n 1 /run/anixops-mesh.pid 2>/dev/null | tr -d ' \r'
  fi
}

# The running process executes the file at $BIN: after an upgrade the old
# process shows the replaced file, "$BIN (deleted)".
runs_binary() {
  mpid="$(main_pid)"
  case "$mpid" in '' | 0 | *[!0-9]*) return 1 ;; esac
  [ "$(readlink "/proc/$mpid/exe" 2>/dev/null)" = "$BIN" ]
}

# A service that fails and is started again by its manager is not running.
not_restarting() {
  [ "$manager" = systemd ] || return 0
  restarts="$(systemctl show -p NRestarts anixops-mesh.service 2>/dev/null | cut -d= -f2)"
  [ -z "$restarts" ] || [ "$restarts" = 0 ]
}

# Kept until the new version runs (0700, root only; it holds the old
# configuration).
had_service=0
was_running=0
was_enabled=0
takeover_done=0
takeover_kept=0
no_start=0
rm -rf "$PREV"
install -d -m 0700 "$PREV"
[ -d "$PREV" ] && [ ! -L "$PREV" ] || die "$PREV is not a directory"
[ -f "$SERVICE_DEF" ] && had_service=1
if [ "$had_service" -eq 1 ]; then
  if is_running; then was_running=1; fi
  if [ "$manager" = systemd ]; then
    systemctl is-enabled --quiet anixops-mesh.service 2>/dev/null && was_enabled=1
  else
    rc-update show default 2>/dev/null | grep -q anixops-mesh && was_enabled=1
  fi
fi
for pair in "bin:$BIN" "config:$CONFIG" "profile:$PROFILE" "service:$SERVICE_DEF"; do
  if [ -f "${pair#*:}" ]; then
    cp -p "${pair#*:}" "$PREV/${pair%%:*}"
  fi
done

# What a failed run put in place is removed again, and what was there before
# comes back: files, service definition and, if it ran, the old service.
put_back() {
  if [ -f "$PREV/$1" ]; then
    cp -p "$PREV/$1" "$2.anixops-new" && mv -f "$2.anixops-new" "$2"
  else
    rm -f "$2"
  fi
}

restore_previous() {
  stop_ours
  rollback_failed=0
  # Only a takeover this run performed is undone; an earlier one stays.
  if [ "$takeover_done" -eq 1 ]; then
    "$BIN" rollback --state-dir "$STATE/takeover" --report "$STATE/rollback-report.json" >/dev/null \
      || rollback_failed=1
  fi
  put_back bin "$BIN"
  put_back config "$CONFIG"
  put_back profile "$PROFILE"
  put_back service "$SERVICE_DEF"
  [ "$manager" = systemd ] && systemctl daemon-reload
  restore_result="the previous installation was not changed"
  if [ "$had_service" -eq 0 ]; then
    restore_result="the files and the service this run created were removed"
  elif [ "$no_start" -eq 1 ]; then
    # Autostart off too: a reboot must not start the old node beside the
    # half-undone takeover.
    autostart_off=0
    if [ "$manager" = systemd ]; then
      systemctl disable anixops-mesh.service >/dev/null 2>&1 && autostart_off=1
    else
      rc-update del anixops-mesh default >/dev/null 2>&1 && autostart_off=1
    fi
    if [ "$autostart_off" -eq 1 ]; then
      restore_result="the previous files and service definition were restored, but nothing was started, the service is stopped and autostart at boot was turned off"
    else
      restore_result="the previous files and service definition were restored, but nothing was started and the service is stopped; turning off autostart at boot FAILED, so turn it off by hand now (systemctl disable anixops-mesh, or rc-update del anixops-mesh default) before the next reboot"
    fi
  elif [ "$was_running" -eq 1 ]; then
    if [ "$manager" = systemd ]; then
      [ "$was_enabled" -eq 1 ] && systemctl enable anixops-mesh.service >/dev/null 2>&1
      systemctl restart anixops-mesh.service >/dev/null 2>&1 || true
    else
      [ "$was_enabled" -eq 1 ] && rc-update add anixops-mesh default >/dev/null 2>&1
      rc-service anixops-mesh restart >/dev/null 2>&1 || true
    fi
    sleep 3
    if is_running && runs_binary; then
      restore_result="the previous version was restored and is running again"
    else
      restore_result="the previous files were restored but the previous service did not start; start it by hand"
    fi
  else
    if [ "$was_enabled" -eq 1 ]; then
      if [ "$manager" = systemd ]; then
        systemctl enable anixops-mesh.service >/dev/null 2>&1 || true
      else
        rc-update add anixops-mesh default >/dev/null 2>&1 || true
      fi
    fi
    restore_result="the previous files were restored; the service had not been running and was left stopped"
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

install -m 0755 "$work/anixops-mesh" "$BIN"
[ -n "$profile_url" ] && install -m 0600 "$work/profile.json" "$PROFILE"
[ -n "$source_config" ] && install -m 0600 "$source_config" "$CONFIG"

if [ "$can_run" -ne 1 ]; then
  rm -rf "$PREV"
  log "installed the program and the configuration; this build cannot run the node yet, so nothing was taken over or started"
  exit 0
fi

if [ "$manager" = systemd ]; then
  cat >"$UNIT" <<EOF
[Unit]
Description=AnixOps intranet mesh node
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=$BIN run --config $CONFIG
Restart=on-failure
RestartSec=5
RestartPreventExitStatus=2 3

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
else
  cat >"$OPENRC" <<EOF
#!/sbin/openrc-run
description="AnixOps intranet mesh node"
command="$BIN"
command_args="run --config $CONFIG"
command_background=true
pidfile="/run/anixops-mesh.pid"
depend() {
  need net
}
EOF
  chmod 0755 "$OPENRC"
fi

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
      # Not started: the takeover is half undone, and the old node must not
      # run beside the programs it took over before the operator finishes.
      no_start=1
      if [ "$manager" = systemd ]; then
        reenable_hint="systemctl enable --now anixops-mesh"
      else
        reenable_hint="rc-update add anixops-mesh default && rc-service anixops-mesh start"
      fi
      restore_previous
      die "takeover failed and could not be fully undone; $restore_result; finish the rollback as the report $STATE/takeover-report.json says (then run: $BIN rollback --state-dir $STATE/takeover); afterwards re-enable autostart and start the service: $reenable_hint"
      ;;
    *)
      restore_previous
      die "takeover failed or was refused; nothing it changed is left changed, and $restore_result; see $STATE/takeover-report.json"
      ;;
  esac
fi

# restart also starts a service that is not running; a running one must be
# restarted, or the old process keeps running the replaced program.
started=0
if [ "$manager" = systemd ]; then
  systemctl enable anixops-mesh.service >/dev/null 2>&1 || true
  systemctl restart anixops-mesh.service >/dev/null 2>&1 && started=1
else
  rc-update add anixops-mesh default >/dev/null 2>&1 || true
  rc-service anixops-mesh restart >/dev/null 2>&1 && started=1
fi
sleep 5
if [ "$started" -eq 1 ]; then
  is_running && runs_binary && not_restarting \
    && [ "$("$BIN" version 2>/dev/null)" = "$new_version" ] || started=0
fi

if [ "$started" -ne 1 ]; then
  log "the node did not start with the new program; restoring the previous installation"
  restore_previous
  die "installation failed: $restore_result; see the service log"
fi
rm -rf "$PREV"
log "installed and running version $new_version"
