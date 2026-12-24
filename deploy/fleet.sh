#!/usr/bin/env bash
# Operate a Nexora devnet over SSH.
#
#   deploy/fleet.sh <devnet-dir> <command> [args]
#
# <devnet-dir> is the output of `nexora testnet --hosts …`: it holds
# inventory.tsv, genesis.json and one directory of keys per node. Hosts
# marked `anchor` in the hosts file run the region anchor service
# (nexora-anchor) instead of a validator; hosts marked `sentry:<validator>`
# run a keyless relaying node in front of that validator.
#
# Commands:
#   setup               prepare every host: user, directories, keys, genesis,
#                       systemd unit, chrony, node exporter, log shipping
#   build               build a Linux binary on the monitor host and fetch it
#                       to deploy/.build/nexora
#   deploy [binary]     install the binary everywhere and start every node at
#                       once (first launch, or after `wipe`)
#   roll [binary]       rolling upgrade: one node at a time, each must catch
#                       up and keep finalizing before the next is touched
#   start|stop|restart [node…]
#   status              height, finalized height and service state per node
#   logs <node> [lines] the node's (or anchor's) journal
#   ssh <node>          a shell on the node
#   wipe --yes          stop every node and delete chain data (keys are kept)
#   monitor-setup       install Docker on the monitor host and start
#                       Prometheus, Loki and Grafana for this devnet
#
# Environment:
#   SSH_USER  (default ubuntu)   login on every host
#   SSH_KEY   (optional)         private key for ssh -i
#   MONITOR   (setup, build, monitor-setup) the monitor host's address
#   GRAFANA_ADMIN_PASSWORD       (monitor-setup) Grafana's admin password
#   ROLL_TIMEOUT (default 180)   seconds a node gets to catch up during roll

set -euo pipefail

usage() { sed -n '2,34p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
die() { echo "fleet: $*" >&2; exit 1; }
log() { echo "==> $*" >&2; }

[[ $# -ge 2 ]] || usage
NET=$1
CMD=$2
shift 2

HERE=$(cd "$(dirname "$0")" && pwd)
INVENTORY="$NET/inventory.tsv"
[[ -f $INVENTORY ]] || die "$INVENTORY not found; generate the devnet with nexora testnet --hosts"
[[ -f $NET/genesis.json ]] || die "$NET/genesis.json not found"

SSH_USER=${SSH_USER:-ubuntu}
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new -o ServerAliveInterval=15)
[[ -n ${SSH_KEY:-} ]] && SSH_OPTS+=(-i "$SSH_KEY")

# Inventory columns: name host cluster peer_id address role
NAMES=()
declare -A HOST CLUSTER ROLE UNIT
while IFS=$'\t' read -r name host cluster _peer _address role _rest; do
  [[ -z $name || $name == \#* ]] && continue
  NAMES+=("$name")
  HOST[$name]=$host
  CLUSTER[$name]=$cluster
  ROLE[$name]=${role:-validator}
  if [[ ${ROLE[$name]} == anchor ]]; then UNIT[$name]=nexora-anchor; else UNIT[$name]=nexora; fi
done <"$INVENTORY"
[[ ${#NAMES[@]} -gt 0 ]] || die "no nodes in $INVENTORY"

remote() { local host=$1; shift; ssh "${SSH_OPTS[@]}" "$SSH_USER@$host" "$@"; }
copy() { scp -q "${SSH_OPTS[@]}" "$@"; }

check_node() { [[ -n ${HOST[$1]:-} ]] || die "unknown node '$1' (known: ${NAMES[*]})"; }
is_anchor() { [[ ${ROLE[$1]} == anchor ]]; }

# Run "$@" once per node in parallel, the node name as the last argument.
# Output is prefixed with the node name; fails if any node failed.
each() {
  local pids=() failed=0 name
  for name in "${NAMES[@]}"; do
    ( "$@" "$name" 2>&1 | sed "s/^/[$name] /" ; exit "${PIPESTATUS[0]}" ) &
    pids+=($!)
  done
  for pid in "${pids[@]}"; do wait "$pid" || failed=1; done
  return $failed
}

need_monitor() { [[ -n ${MONITOR:-} ]] || die "set MONITOR to the monitor host's address (terraform output monitor_ip)"; }

# The node's chain head, as "height finalized", via its own RPC.
head_of() {
  remote "${HOST[$1]}" "/usr/local/bin/nexora status --rpc http://127.0.0.1:8545 2>/dev/null" |
    awk '/^height/ { h = $3; f = $5; sub(/\)/, "", f); print h, f }'
}

# ── setup ───────────────────────────────────────────────────────────────────

setup_anchor() {
  local name=$1 host=${HOST[$1]} dir="$NET/$1"
  for f in anchor.key anchor.env; do
    [[ -f $dir/$f ]] || die "$dir/$f missing"
  done
  copy "$dir/anchor.key" "$dir/anchor.env" "$HERE/systemd/nexora-anchor.service" "$SSH_USER@$host:/tmp/"
  remote "$host" 'bash -s' <<'EOF'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
sudo apt-get update -qq
sudo apt-get install -y -qq chrony >/dev/null
id nexora >/dev/null 2>&1 || sudo useradd --system --home /var/lib/nexora --shell /usr/sbin/nologin nexora
sudo install -d -o root -g nexora -m 0750 /etc/nexora
sudo install -o root -g nexora -m 0640 /tmp/anchor.key /etc/nexora/anchor.key
sudo install -o root -g nexora -m 0644 /tmp/anchor.env /etc/nexora/anchor.env
sudo install -m 0644 /tmp/nexora-anchor.service /etc/systemd/system/nexora-anchor.service
rm -f /tmp/anchor.key
sudo systemctl daemon-reload
sudo systemctl enable nexora-anchor >/dev/null 2>&1
echo "ready"
EOF
}

setup_node() {
  local name=$1 host=${HOST[$1]} dir="$NET/$1"
  if is_anchor "$name"; then setup_anchor "$name"; return; fi
  local files=(node.key nexora.env)
  # Sentries hold no validator key.
  [[ ${ROLE[$name]} == sentry ]] || files+=(validator.key)
  for f in "${files[@]}"; do
    [[ -f $dir/$f ]] || die "$dir/$f missing"
  done
  copy "$NET/genesis.json" "${files[@]/#/$dir/}" \
    "$HERE/systemd/nexora.service" "$SSH_USER@$host:/tmp/"
  local alloy=""
  if [[ -n ${MONITOR:-} ]]; then
    sed -e "s/@NODE@/$name/" -e "s/@CLUSTER@/${CLUSTER[$name]}/" -e "s/@LOKI@/$MONITOR/" \
      "$HERE/monitoring/alloy/config.alloy" >"$TMP/$name.alloy"
    copy "$TMP/$name.alloy" "$SSH_USER@$host:/tmp/config.alloy"
    alloy=1
  fi
  remote "$host" "ALLOY=$alloy bash -s" <<'EOF'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
sudo apt-get update -qq
sudo apt-get install -y -qq chrony prometheus-node-exporter curl gpg >/dev/null
# AWS's local time source: sub-millisecond, no internet round trip.
if ! grep -q 169.254.169.123 /etc/chrony/chrony.conf; then
  echo 'server 169.254.169.123 prefer iburst minpoll 4 maxpoll 4' | sudo tee -a /etc/chrony/chrony.conf >/dev/null
  sudo systemctl restart chrony
fi
id nexora >/dev/null 2>&1 || sudo useradd --system --home /var/lib/nexora --shell /usr/sbin/nologin nexora
sudo install -d -o root -g nexora -m 0750 /etc/nexora
sudo install -d -o nexora -g nexora -m 0700 /var/lib/nexora
sudo install -o root -g nexora -m 0644 /tmp/genesis.json /etc/nexora/genesis.json
if [ -f /tmp/validator.key ]; then
  sudo install -o root -g nexora -m 0640 /tmp/validator.key /etc/nexora/validator.key
fi
sudo install -o root -g nexora -m 0644 /tmp/nexora.env /etc/nexora/nexora.env
# The network identity lives in the data directory. Always take the devnet
# directory's: every peer's nexora.env names this node by that key's peer id.
sudo install -o nexora -g nexora -m 0600 /tmp/node.key /var/lib/nexora/node.key
sudo install -m 0644 /tmp/nexora.service /etc/systemd/system/nexora.service
rm -f /tmp/validator.key /tmp/node.key
sudo systemctl daemon-reload
sudo systemctl enable nexora >/dev/null 2>&1
if [ -n "$ALLOY" ]; then
  if ! command -v alloy >/dev/null; then
    sudo install -d -m 0755 /etc/apt/keyrings
    curl -fsSL https://apt.grafana.com/gpg.key | sudo gpg --dearmor --yes -o /etc/apt/keyrings/grafana.gpg
    echo "deb [signed-by=/etc/apt/keyrings/grafana.gpg] https://apt.grafana.com stable main" |
      sudo tee /etc/apt/sources.list.d/grafana.list >/dev/null
    sudo apt-get update -qq
    sudo apt-get install -y -qq alloy >/dev/null
  fi
  sudo usermod -aG systemd-journal alloy
  sudo install -m 0644 /tmp/config.alloy /etc/alloy/config.alloy
  sudo systemctl enable alloy >/dev/null 2>&1
  sudo systemctl restart alloy
fi
echo "ready"
EOF
}

cmd_setup() {
  [[ -n ${MONITOR:-} ]] || log "MONITOR not set: skipping log shipping"
  TMP=$(mktemp -d)
  trap 'rm -rf "$TMP"' EXIT
  each setup_node
}

# ── binaries ────────────────────────────────────────────────────────────────

BUILD_DIR="$HERE/.build"

cmd_build() {
  need_monitor
  local root
  root=$(cd "$HERE/.." && pwd)
  log "uploading the source tree to $MONITOR"
  [[ -z $(git -C "$root" status --porcelain --untracked-files=no) ]] ||
    log "note: uncommitted changes are not included; the build is of HEAD"
  git -C "$root" archive --format=tar HEAD |
    remote "$MONITOR" 'rm -rf ~/nexora-src && mkdir -p ~/nexora-src && tar -x -C ~/nexora-src'
  log "building on $MONITOR (first build installs Rust and takes a few minutes)"
  remote "$MONITOR" 'bash -s' <<'EOF'
set -euo pipefail
if ! command -v cargo >/dev/null && [ ! -x ~/.cargo/bin/cargo ]; then
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq build-essential >/dev/null
  curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal >/dev/null
fi
. ~/.cargo/env
cd ~/nexora-src
cargo build --release --locked
EOF
  mkdir -p "$BUILD_DIR"
  copy "$SSH_USER@$MONITOR:nexora-src/target/release/nexora" "$BUILD_DIR/nexora"
  log "built $(git -C "$root" rev-parse --short HEAD): $BUILD_DIR/nexora"
}

binary_arg() {
  local bin=${1:-$BUILD_DIR/nexora}
  [[ -f $bin ]] || die "no binary at $bin (run: fleet.sh $NET build, or pass a path)"
  echo "$bin"
}

install_binary() {
  local host=${HOST[$2]}
  copy "$1" "$SSH_USER@$host:/tmp/nexora.new"
  remote "$host" 'sudo install -m 0755 /tmp/nexora.new /usr/local/bin/nexora.new && rm /tmp/nexora.new'
}

# Swap the staged binary in and restart.
activate() {
  remote "${HOST[$1]}" "sudo mv /usr/local/bin/nexora.new /usr/local/bin/nexora && sudo systemctl restart ${UNIT[$1]}"
}

cmd_deploy() {
  local bin
  bin=$(binary_arg "${1:-}")
  log "installing $bin on ${#NAMES[@]} nodes"
  each install_binary "$bin"
  log "starting every node"
  each activate
  log "started; watch progress with: fleet.sh $NET status"
}

cmd_roll() {
  local bin timeout=${ROLL_TIMEOUT:-180}
  bin=$(binary_arg "${1:-}")
  log "staging $bin on every node"
  each install_binary "$bin"
  for name in "${NAMES[@]}"; do
    local before after deadline
    if is_anchor "$name"; then
      log "$name: restarting anchor"
      activate "$name"
      continue
    fi
    before=$(head_of "$name" | cut -d' ' -f2 || true)
    before=${before:-0}
    log "$name: restarting (finalized $before)"
    activate "$name"
    # Healthy once its finalized height has moved two past where it stopped:
    # it rejoined the network and follows the chain, not just serves RPC.
    # (Whether it votes again shows on the dashboard as its slot wins.)
    deadline=$((SECONDS + timeout))
    while :; do
      sleep 3
      after=$(head_of "$name" | cut -d' ' -f2 || true)
      [[ -n $after && $after -ge $((before + 2)) ]] && break
      if ((SECONDS > deadline)); then
        die "$name did not resume finalizing within ${timeout}s (at ${after:-?}); rollout stopped, the other nodes are untouched. Inspect: fleet.sh $NET logs $name"
      fi
    done
    log "$name: healthy at $after"
  done
  log "rollout complete"
}

# ── day-to-day ──────────────────────────────────────────────────────────────

service_cmd() {
  local action=$1
  shift
  local targets=("$@")
  [[ ${#targets[@]} -gt 0 ]] || targets=("${NAMES[@]}")
  for name in "${targets[@]}"; do check_node "$name"; done
  for name in "${targets[@]}"; do
    remote "${HOST[$name]}" "sudo systemctl $action ${UNIT[$name]}" &
  done
  wait
}

status_line() {
  local name=$1 state head
  state=$(remote "${HOST[$name]}" "systemctl is-active ${UNIT[$name]}" 2>/dev/null || true)
  if is_anchor "$name"; then
    head="(anchor)"
  else
    head=$(head_of "$name" 2>/dev/null || true)
  fi
  printf '%-10s %-16s %-9s %-10s %s\n' "$name" "${HOST[$name]}" "${CLUSTER[$name]}" "${state:-unreachable}" "${head:--}"
}

cmd_status() {
  printf '%-10s %-16s %-9s %-10s %s\n' NODE HOST CLUSTER SERVICE "HEIGHT FINALIZED"
  local name
  for name in "${NAMES[@]}"; do status_line "$name" & done | sort
  wait
}

cmd_wipe() {
  [[ ${1:-} == --yes ]] || die "wipe deletes every node's chain data; run: fleet.sh $NET wipe --yes"
  log "stopping and wiping chain data on every node (keys are kept)"
  wipe_node() {
    if is_anchor "$1"; then
      remote "${HOST[$1]}" 'sudo systemctl stop nexora-anchor'
      return
    fi
    remote "${HOST[$1]}" 'sudo systemctl stop nexora; sudo find /var/lib/nexora -mindepth 1 ! -name node.key -delete'
  }
  each wipe_node
}

cmd_monitor_setup() {
  need_monitor
  [[ -n ${GRAFANA_ADMIN_PASSWORD:-} ]] || die "set GRAFANA_ADMIN_PASSWORD"
  local tmp
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  cp -r "$HERE/monitoring" "$tmp/"
  mkdir -p "$tmp/monitoring/prometheus/targets"
  cp "$NET/prometheus-targets.json" "$tmp/monitoring/prometheus/targets/nexora.json"
  sed 's/:9615"/:9100"/' "$NET/prometheus-targets.json" >"$tmp/monitoring/prometheus/targets/node.json"
  rm -rf "$tmp/monitoring/alloy"
  # Compose reads the password from .env; it never appears on a command line.
  (umask 077 && printf 'GRAFANA_ADMIN_PASSWORD=%s\n' "$GRAFANA_ADMIN_PASSWORD" >"$tmp/monitoring/.env")
  log "copying the monitoring stack to $MONITOR"
  remote "$MONITOR" 'rm -rf ~/monitoring'
  tar -C "$tmp" -cf - monitoring | remote "$MONITOR" 'tar -xf - -C ~'
  remote "$MONITOR" 'bash -s' <<'EOF'
set -euo pipefail
if ! command -v docker >/dev/null; then
  curl -fsSL https://get.docker.com | sudo sh >/dev/null
fi
cd ~/monitoring
chmod 600 .env
sudo docker compose up -d
# Pick up new targets and rules without a restart.
curl -fsS -X POST http://127.0.0.1:9090/-/reload >/dev/null 2>&1 || true
EOF
  log "Grafana: http://$MONITOR:3000 (admin / \$GRAFANA_ADMIN_PASSWORD)"
}

case $CMD in
  setup) cmd_setup ;;
  build) cmd_build ;;
  deploy) cmd_deploy "$@" ;;
  roll) cmd_roll "$@" ;;
  start | stop | restart) service_cmd "$CMD" "$@" ;;
  status) cmd_status ;;
  logs)
    [[ $# -ge 1 ]] || usage
    check_node "$1"
    remote "${HOST[$1]}" "sudo journalctl -u ${UNIT[$1]} -n ${2:-200} --no-pager"
    ;;
  ssh)
    [[ $# -ge 1 ]] || usage
    check_node "$1"
    exec ssh "${SSH_OPTS[@]}" -t "$SSH_USER@${HOST[$1]}"
    ;;
  wipe) cmd_wipe "$@" ;;
  monitor-setup) cmd_monitor_setup ;;
  *) usage ;;
esac
