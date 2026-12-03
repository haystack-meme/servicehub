#!/bin/sh
# Install the nginx config for Service Hub on a node: the default site (http ->
# https, welcome page on 443, public /srv/public at /files/), the port slots, and on the hub node (--hub) the
# hub on 443. The config files are the same on every node; only
# snippets/servicehub-tls.conf names the node's certificate (NGINX_TLS_CERT /
# NGINX_TLS_KEY in local.env, the same paths on every node).
#
#   deploy/install-nginx.sh <ssh-host> [--hub]
#
# Needs nginx >= 1.25.1 on the node. If the new config fails `nginx -t`, the
# previous files are put back and nothing is reloaded. The temporary copy of
# the previous files is removed either way.
set -eu
. "$(dirname "$0")/common.sh"
host=${1:?usage: $0 <ssh-host> [--hub]}; hub=${2:-}
cert=${NGINX_TLS_CERT:-/etc/ssl/servicehub/server.crt}
key=${NGINX_TLS_KEY:-/etc/ssl/servicehub/server.key}
tmp=$(mktemp -d)
printf 'ssl_certificate     %s;\nssl_certificate_key %s;\nssl_protocols TLSv1.2 TLSv1.3;\n' "$cert" "$key" > "$tmp/servicehub-tls.conf"
for f in default-site.conf servicehub-slots.conf servicehub-hub.conf public-files.conf; do put "$host" deploy/nginx/$f /tmp/svchub-$f; done
put "$host" "$tmp/servicehub-tls.conf" /tmp/svchub-servicehub-tls.conf; rm -rf "$tmp"
on "$host" "set -e
command -v nginx >/dev/null || { echo 'nginx is not installed' >&2; exit 1; }
sudo test -r '$cert' && sudo test -r '$key' || { echo 'certificate $cert / $key not found' >&2; exit 1; }
b=/etc/nginx/.svchub-backup; sudo rm -rf \$b; sudo mkdir -p \$b
for f in sites-available/default conf.d/servicehub-slots.conf conf.d/servicehub-hub.conf snippets/servicehub-tls.conf snippets/servicehub-files.conf; do
  [ -e /etc/nginx/\$f ] && sudo cp -a /etc/nginx/\$f \$b/\$(echo \$f | tr / _) || true; done
sudo install -d /etc/nginx/snippets
sudo install -m 644 /tmp/svchub-servicehub-tls.conf /etc/nginx/snippets/servicehub-tls.conf
sudo install -m 644 /tmp/svchub-public-files.conf /etc/nginx/snippets/servicehub-files.conf
[ -d /srv/public ] || sudo install -d -m 755 -o \$(id -un) -g \$(id -gn) /srv/public
sudo install -m 644 /tmp/svchub-default-site.conf /etc/nginx/sites-available/default
sudo ln -sf /etc/nginx/sites-available/default /etc/nginx/sites-enabled/default
sudo install -m 644 /tmp/svchub-servicehub-slots.conf /etc/nginx/conf.d/servicehub-slots.conf
if [ '$hub' = --hub ]; then sudo install -m 644 /tmp/svchub-servicehub-hub.conf /etc/nginx/conf.d/servicehub-hub.conf; else sudo rm -f /etc/nginx/conf.d/servicehub-hub.conf; fi
rm -f /tmp/svchub-*
if sudo nginx -t 2>/tmp/svchub-nginx-t; then
  sudo systemctl enable -q nginx; sudo systemctl reload nginx 2>/dev/null || sudo systemctl restart nginx
  sudo rm -rf \$b
  echo \"\$(hostname): nginx config installed$( [ "$hub" = --hub ] && echo ' (with the hub on 443)')\"
else
  cat /tmp/svchub-nginx-t >&2
  sudo rm -f /etc/nginx/conf.d/servicehub-hub.conf
  for f in sites-available/default conf.d/servicehub-slots.conf conf.d/servicehub-hub.conf snippets/servicehub-tls.conf snippets/servicehub-files.conf; do
    s=\$b/\$(echo \$f | tr / _); [ -e \$s ] && sudo cp -a \$s /etc/nginx/\$f || true; done
  sudo rm -rf \$b
  echo 'nginx -t failed: previous config restored, nothing reloaded' >&2; exit 1
fi"
