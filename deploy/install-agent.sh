#!/bin/sh
# Install or upgrade the Service Hub agent on a node and register it with the hub.
#   deploy/install-agent.sh <ssh-host> <address-the-hub-uses>   e.g. deploy/install-agent.sh node1 192.168.1.21
# Re-running keeps the node's existing key.
set -eu
. "$(dirname "$0")/common.sh"
need_hub
node=$1; addr=$2
make -s all
hubpub=$(on "$HUB" "$HUB_DIR/servicehub --pubkey --key $HUB_DIR/hub.key")
tmp=$(mktemp); render deploy/servicehub-agent.service "$AGENT_PORT" > "$tmp"
put "$node" bin/servicehub-agent /tmp/servicehub-agent
put "$node" "$tmp" "/tmp/$AGENT_UNIT.service"; rm -f "$tmp"
agentpub=$(on "$node" "set -e
sudo install -m 0755 /tmp/servicehub-agent /usr/local/bin/servicehub-agent && rm -f /tmp/servicehub-agent
sudo install -d -m 0700 /etc/servicehub
sudo test -f /etc/servicehub/agent.key || sudo servicehub-agent --keygen --key /etc/servicehub/agent.key >/dev/null 2>&1
echo '$hubpub' | sudo tee /etc/servicehub/hub.pub >/dev/null
sudo install -m 0644 /tmp/$AGENT_UNIT.service /etc/systemd/system/ && rm -f /tmp/$AGENT_UNIT.service
sudo systemctl daemon-reload
sudo systemctl enable $AGENT_UNIT >/dev/null 2>&1
sudo systemctl restart $AGENT_UNIT
sudo servicehub-agent --pubkey --key /etc/servicehub/agent.key" < /dev/null | tail -1)
[ -n "$agentpub" ] || { echo "$node: install failed" >&2; exit 1; }
# register in the hub's config.json (the hub re-reads it on every request)
on "$HUB" "python3 - '$node' '$addr:$AGENT_PORT' '$agentpub' '$HUB_DIR/config.json'" <<'PY'
import json, os, sys
node, addr, pub, p = sys.argv[1:5]
c = json.load(open(p)) if os.path.exists(p) else {}
c.setdefault("nodes", {}).setdefault(node, {}).update({"addr": addr, "pubkey": pub})  # keeps other fields (gpus)
c.setdefault("services", {})
open(p + ".tmp", "w").write(json.dumps(c, indent=2) + "\n"); os.replace(p + ".tmp", p)
PY
echo "$node: agent on $addr:$AGENT_PORT, key $agentpub (registered with hub on $HUB)"
