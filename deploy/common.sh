# Shared settings for the deploy scripts. Override any of them in ../local.env.
cd "$(dirname "$0")/.."
[ -f local.env ] && . ./local.env
HUB=${HUB:-}                                # ssh host that runs the hub
HUB_DIR=${HUB_DIR:-/opt/servicehub}         # hub install dir on $HUB
HUB_PORT=${HUB_PORT:-8700}
HUB_LISTEN=${HUB_LISTEN:-0.0.0.0}
HUB_TLS=${HUB_TLS:-1}                       # 1 = HTTPS with a self-signed certificate
HUB_ARGS=${HUB_ARGS:-}                      # extra hub flags, e.g. --trust-proxy behind a local reverse proxy
HUB_UNIT=${HUB_UNIT:-servicehub}            # systemd unit names (without .service)
AGENT_UNIT=${AGENT_UNIT:-servicehub-agent}
AGENT_PORT=${AGENT_PORT:-8701}

# on HOST CMD: run a shell snippet on HOST (locally if HOST is this machine)
on() { if [ "$1" = "$(hostname)" ] || [ "$1" = localhost ]; then sh -c "$2"; else ssh "$1" "$2"; fi; }
# put HOST SRC DST: copy a file to HOST
put() { if [ "$1" = "$(hostname)" ] || [ "$1" = localhost ]; then cp "$2" "$3"; else scp -q "$2" "$1:$3"; fi; }
render() { sed -e "s|@PORT@|$2|g" -e "s|@DIR@|$HUB_DIR|g" -e "s|@LISTEN@|$HUB_LISTEN|g" -e "s|@USER@|${3:-}|g" -e "s|@TLS@|$([ "$HUB_TLS" = 1 ] && echo --tls)|g" -e "s|@ARGS@|$HUB_ARGS|g" "$1"; }
need_hub() { [ -n "$HUB" ] || { echo "set HUB (ssh host of the hub) in local.env or the environment" >&2; exit 1; }; }
