#!/bin/sh
# Install or upgrade the Service Hub controller on $HUB (see deploy/common.sh).
# First run creates the hub key and an empty config.json. The web UI starts
# without a password; set one in the UI.
set -eu
. "$(dirname "$0")/common.sh"
need_hub
make -s all
user=$(on "$HUB" 'id -un')
scheme=http; [ "$HUB_TLS" = 1 ] && scheme=https
tmp=$(mktemp); render deploy/servicehub.service "$HUB_PORT" "$user" > "$tmp"
put "$HUB" bin/servicehub /tmp/servicehub.new
put "$HUB" "$tmp" "/tmp/$HUB_UNIT.service"; rm -f "$tmp"
on "$HUB" "set -e
sudo install -d -o $user -g $user $HUB_DIR
install -m 0755 /tmp/servicehub.new $HUB_DIR/servicehub && rm -f /tmp/servicehub.new
[ -f $HUB_DIR/hub.key ] || $HUB_DIR/servicehub --keygen --key $HUB_DIR/hub.key >/dev/null 2>&1
[ -f $HUB_DIR/config.json ] || printf '{\n  \"defaults\": {\"user\": \"$user\"},\n  \"nodes\": {},\n  \"services\": {}\n}\n' > $HUB_DIR/config.json
sudo install -m 0644 /tmp/$HUB_UNIT.service /etc/systemd/system/ && rm -f /tmp/$HUB_UNIT.service
sudo systemctl daemon-reload
sudo systemctl enable $HUB_UNIT >/dev/null 2>&1
sudo systemctl restart $HUB_UNIT"
[ -n "$(on "$HUB" "test -f $HUB_DIR/auth.json && echo y")" ] || echo "no password set yet: open $scheme://$HUB:$HUB_PORT and set one"
echo "hub on $scheme://$HUB:$HUB_PORT, key $(on "$HUB" "$HUB_DIR/servicehub --pubkey --key $HUB_DIR/hub.key")"
