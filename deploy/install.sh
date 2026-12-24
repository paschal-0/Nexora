#!/usr/bin/env bash
# Install a Nexora node on a Linux host (Ubuntu 22.04+ / Debian 12+ tested).
#
#   curl -sSfL https://raw.githubusercontent.com/paschal-0/Nexora/main/deploy/install.sh \
#     | sudo bash -s -- [options]
#
# Without --genesis-url it prepares the host and keys and prints what to send
# the testnet coordinator (the gentx step); run it again with --genesis-url
# and --peer once the genesis file is published, and the node starts.
#
# Options:
#   --version vX.Y.Z      release to install (default: the latest release)
#   --binary PATH         install this binary instead of downloading one
#   --from-source         build from the repository with cargo instead
#   --genesis-url URL     genesis.json to join (starts the node)
#   --genesis-sha256 HEX  expected checksum of that file (recommended)
#   --peer MULTIADDR      a peer to connect to; repeatable
#   --name NAME           node name on dashboards (default: hostname)
#   --sentry              run as a keyless relay in front of a validator
#   --reserved-only       talk only to --peer nodes (validator behind sentries)
#   --attest-port PORT    UDP port for region attestation (default 9944)
#   --p2p-port PORT       TCP port for p2p (default 30333)
#   --snapshot-from URL   first start only: restore from this node's snapshot
#   --trusted-block H:HASH  the snapshot block to trust (with --snapshot-from)
#   --uninstall           stop and remove the service and binary (keys and
#                         chain data in /var/lib/nexora and /etc/nexora stay)
#
# Files:
#   /usr/local/bin/nexora              the binary
#   /etc/nexora/validator.key          consensus key (validators; back it up)
#   /etc/nexora/genesis.json           the chain's genesis
#   /etc/nexora/nexora.env             the node's arguments (NEXORA_ARGS)
#   /var/lib/nexora                    chain database and p2p key (node.key)

set -euo pipefail

REPO="paschal-0/Nexora"
VERSION="latest"
BINARY=""
FROM_SOURCE=0
GENESIS_URL=""
GENESIS_SHA=""
PEERS=()
NAME="$(hostname -s 2>/dev/null || hostname)"
SENTRY=0
RESERVED=0
ATTEST_PORT=9944
P2P_PORT=30333
SNAPSHOT_FROM=""
TRUSTED_BLOCK=""
UNINSTALL=0

die() { echo "install: $*" >&2; exit 1; }
log() { echo "==> $*" >&2; }
usage() { sed -n '2,33p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }

while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --binary) BINARY="$2"; shift 2 ;;
    --from-source) FROM_SOURCE=1; shift ;;
    --genesis-url) GENESIS_URL="$2"; shift 2 ;;
    --genesis-sha256) GENESIS_SHA="$2"; shift 2 ;;
    --peer) PEERS+=("$2"); shift 2 ;;
    --name) NAME="$2"; shift 2 ;;
    --sentry) SENTRY=1; shift ;;
    --reserved-only) RESERVED=1; shift ;;
    --attest-port) ATTEST_PORT="$2"; shift 2 ;;
    --p2p-port) P2P_PORT="$2"; shift 2 ;;
    --snapshot-from) SNAPSHOT_FROM="$2"; shift 2 ;;
    --trusted-block) TRUSTED_BLOCK="$2"; shift 2 ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) usage ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
done

[ "$(id -u)" -eq 0 ] || die "run as root (sudo)"
[ "$(uname -s)" = Linux ] || die "Linux only"
command -v systemctl >/dev/null || die "systemd is required"
if [ -n "$SNAPSHOT_FROM" ] && [ -z "$TRUSTED_BLOCK" ]; then
  die "--snapshot-from needs --trusted-block"
fi

if [ "$UNINSTALL" -eq 1 ]; then
  systemctl disable --now nexora 2>/dev/null || true
  rm -f /etc/systemd/system/nexora.service /usr/local/bin/nexora
  systemctl daemon-reload
  log "removed; keys and data remain in /etc/nexora and /var/lib/nexora"
  exit 0
fi

# --- binary -----------------------------------------------------------------

install_binary() {
  local tmp; tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' RETURN
  if [ -n "$BINARY" ]; then
    install -m 0755 "$BINARY" /usr/local/bin/nexora
  elif [ "$FROM_SOURCE" -eq 1 ]; then
    command -v cargo >/dev/null || die "--from-source needs cargo (https://rustup.rs)"
    command -v git >/dev/null || die "--from-source needs git"
    local ref="main"; [ "$VERSION" != latest ] && ref="$VERSION"
    log "building $REPO@$ref (takes several minutes)"
    git clone --depth 1 --branch "$ref" "https://github.com/$REPO.git" "$tmp/src"
    (cd "$tmp/src" && cargo build --release --locked)
    install -m 0755 "$tmp/src/target/release/nexora" /usr/local/bin/nexora
  else
    local arch
    case "$(uname -m)" in
      x86_64|amd64) arch=x86_64 ;;
      aarch64|arm64) arch=aarch64 ;;
      *) die "no release build for $(uname -m); use --from-source" ;;
    esac
    local asset="nexora-$arch-linux.tar.gz" base
    if [ "$VERSION" = latest ]; then
      base="https://github.com/$REPO/releases/latest/download"
    else
      base="https://github.com/$REPO/releases/download/$VERSION"
    fi
    log "downloading $asset ($VERSION)"
    curl -sSfL "$base/$asset" -o "$tmp/$asset" || die "download failed: $base/$asset"
    curl -sSfL "$base/$asset.sha256" -o "$tmp/$asset.sha256" || die "checksum download failed"
    (cd "$tmp" && sha256sum -c "$asset.sha256" >/dev/null) || die "checksum mismatch for $asset"
    tar -xzf "$tmp/$asset" -C "$tmp"
    install -m 0755 "$tmp/nexora" /usr/local/bin/nexora
  fi
  log "installed $(/usr/local/bin/nexora --version)"
}

install_binary

# --- user, directories, keys ------------------------------------------------

id nexora >/dev/null 2>&1 || useradd --system --home /var/lib/nexora --shell /usr/sbin/nologin nexora
install -d -o nexora -g nexora -m 0750 /var/lib/nexora
install -d -o root -g nexora -m 0750 /etc/nexora

if [ "$SENTRY" -eq 0 ] && [ ! -f /etc/nexora/validator.key ]; then
  (umask 077 && /usr/local/bin/nexora keygen --out /etc/nexora/validator.key >/dev/null)
  chown root:nexora /etc/nexora/validator.key
  chmod 0640 /etc/nexora/validator.key
  log "generated /etc/nexora/validator.key: back it up somewhere offline"
fi
PEER_ID="$(runuser -u nexora -- /usr/local/bin/nexora peer-id --data-dir /var/lib/nexora)"

# Clock discipline matters for slot timing.
if ! systemctl is-active --quiet chrony 2>/dev/null && ! systemctl is-active --quiet systemd-timesyncd 2>/dev/null; then
  if command -v apt-get >/dev/null; then
    log "installing chrony"
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq chrony >/dev/null || true
  fi
fi

# --- systemd unit -----------------------------------------------------------

cat > /etc/systemd/system/nexora.service <<'UNIT'
[Unit]
Description=Nexora node
Wants=network-online.target
After=network-online.target

[Service]
User=nexora
Group=nexora
EnvironmentFile=/etc/nexora/nexora.env
ExecStart=/usr/local/bin/nexora $NEXORA_ARGS
Restart=always
RestartSec=3
TimeoutStopSec=30
KillSignal=SIGINT
LimitNOFILE=65536
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/nexora
ReadOnlyPaths=/etc/nexora

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload

PUBLIC_IP="$(curl -sSf4 --max-time 5 https://api.ipify.org 2>/dev/null || echo '<public-ip>')"

# --- not joining yet: print the gentx step ----------------------------------

if [ -z "$GENESIS_URL" ]; then
  echo
  echo "Host prepared. Peer id: $PEER_ID"
  if [ "$SENTRY" -eq 0 ]; then
    cat <<EOF

To apply as a genesis validator, create an operator account on a machine you
control (not this one), then sign a gentx here and send gentx.json to the
testnet coordinator:

  nexora keygen --out operator.key          # on your own machine; keep offline
  sudo -u nexora nexora validator gentx \\
      --validator-key /etc/nexora/validator.key \\
      --operator 0x<your operator address> \\
      --cluster <africa|europe|asia|americas> \\
      --chain-id <chain id from the coordinator> \\
      --name "<your name>" \\
      --endpoint $PUBLIC_IP:$ATTEST_PORT \\
      --p2p /ip4/$PUBLIC_IP/tcp/$P2P_PORT/p2p/$PEER_ID \\
      --out /tmp/gentx.json

EOF
  fi
  echo "When the genesis file is published, run this installer again with"
  echo "--genesis-url URL --genesis-sha256 HEX and the published --peer addresses."
  exit 0
fi

# --- join -------------------------------------------------------------------

log "fetching genesis"
curl -sSfL "$GENESIS_URL" -o /etc/nexora/genesis.json.new || die "cannot fetch $GENESIS_URL"
if [ -n "$GENESIS_SHA" ]; then
  echo "$GENESIS_SHA  /etc/nexora/genesis.json.new" | sha256sum -c - >/dev/null \
    || { rm -f /etc/nexora/genesis.json.new; die "genesis checksum mismatch"; }
fi
/usr/local/bin/nexora genesis check --genesis /etc/nexora/genesis.json.new >/dev/null \
  || { rm -f /etc/nexora/genesis.json.new; die "the genesis file does not validate"; }
mv /etc/nexora/genesis.json.new /etc/nexora/genesis.json
chown root:nexora /etc/nexora/genesis.json
chmod 0640 /etc/nexora/genesis.json

ARGS="--genesis /etc/nexora/genesis.json --data-dir /var/lib/nexora"
ARGS+=" --node-name $NAME --p2p-listen /ip4/0.0.0.0/tcp/$P2P_PORT"
ARGS+=" --rpc-addr 127.0.0.1:8545 --metrics-addr 127.0.0.1:9615"
if [ "$SENTRY" -eq 1 ]; then
  ARGS+=" --sentry"
else
  ARGS+=" --validator-key /etc/nexora/validator.key --attest-listen 0.0.0.0:$ATTEST_PORT"
fi
[ "$RESERVED" -eq 1 ] && ARGS+=" --reserved-only"
for peer in "${PEERS[@]}"; do ARGS+=" --peer $peer"; done
# Restoring from a snapshot only applies to an empty data directory.
if [ -n "$SNAPSHOT_FROM" ] && [ -z "$(ls -A /var/lib/nexora | grep -v '^node.key$' || true)" ]; then
  ARGS+=" --snapshot-from $SNAPSHOT_FROM --trusted-block $TRUSTED_BLOCK"
fi
printf 'NEXORA_ARGS="%s"\n' "$ARGS" > /etc/nexora/nexora.env
chmod 0640 /etc/nexora/nexora.env
chown root:nexora /etc/nexora/nexora.env

systemctl enable --now nexora >/dev/null 2>&1
systemctl restart nexora
sleep 3
systemctl is-active --quiet nexora || { journalctl -u nexora -n 30 --no-pager; die "the node did not start"; }

cat <<EOF

The node is running.
  status:   nexora status
  logs:     journalctl -u nexora -f
  peer:     /ip4/$PUBLIC_IP/tcp/$P2P_PORT/p2p/$PEER_ID

Open TCP $P2P_PORT$( [ "$SENTRY" -eq 0 ] && echo " and UDP $ATTEST_PORT") to the internet. RPC and metrics
listen on 127.0.0.1 only; put a reverse proxy in front if you want to expose them.
EOF
