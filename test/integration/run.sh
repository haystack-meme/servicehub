#!/bin/bash
# Service Hub integration test: a hub and three systemd nodes in Docker.
#   make && test/integration/run.sh        (needs Docker; cleans up after itself)
# KEEP=1 leaves the containers running for poking around.
set -uo pipefail
cd "$(dirname "$0")"
P=shtest; NET=$P-net; HUBPORT=${HUBPORT:-18700}
pass=0; fail=0
ok()   { echo "  ok   $*"; pass=$((pass+1)); }
bad()  { echo "  FAIL $*"; fail=$((fail+1)); }
check(){ local name=$1; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }
cleanup() { docker rm -f $P-hub $P-hub2 $P-node1 $P-node2 $P-node3 >/dev/null 2>&1; docker network rm $NET >/dev/null 2>&1; rm -f servicehub servicehub-agent hubpub jar; }
[ "${KEEP:-}" ] || trap cleanup EXIT
cleanup

echo "== build"
cp ../../bin/servicehub ../../bin/servicehub-agent . || { echo "run make first"; exit 1; }
docker build -q -t $P-img . >/dev/null || exit 1
docker network create $NET >/dev/null

node() { docker run -d --name $P-$1 --hostname $1 --network $NET --privileged --cgroupns=private \
  --tmpfs /run --tmpfs /run/lock $P-img >/dev/null; }
for n in node1 node2 node3; do node $n; done
docker run -d --name $P-hub --network $NET -p 127.0.0.1:$HUBPORT:8700 --entrypoint sleep $P-img infinity >/dev/null
docker exec $P-hub sh -c 'mkdir -p /data && servicehub --keygen --key /data/hub.key' > hubpub 2>/dev/null
for n in node1 node2 node3; do
  for i in $(seq 30); do docker exec $P-$n systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded' && break; sleep 0.5; done
  docker exec $P-$n sh -c "mkdir -p /etc/servicehub && echo $(cat hubpub) > /etc/servicehub/hub.pub && systemctl enable --now servicehub-agent 2>/dev/null"
done
sleep 1
cfg='{"defaults":{"user":"demo"},"nodes":{'
for n in node1 node2 node3; do
  k=$(docker exec $P-$n servicehub-agent --pubkey --key /etc/servicehub/agent.key)
  cfg+="\"$n\":{\"addr\":\"$n:8701\",\"pubkey\":\"$k\"},"
done
cfg="${cfg%,}},\"services\":{}}"
echo "$cfg" | docker exec -i $P-hub sh -c 'cat > /data/config.json'
docker exec -d $P-hub servicehub --serve --tls --listen 0.0.0.0 --key /data/hub.key --config /data/config.json
sleep 1

H=https://127.0.0.1:$HUBPORT; AUTH=()
api()  { curl -sk "${AUTH[@]}" -H 'content-type: application/json' "$@"; }
code() { curl -sk -o /dev/null -w '%{http_code}' "${AUTH[@]}" -H 'content-type: application/json' "$@"; }
jq_()  { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
state(){ api $H/api/state | jq_ "[s for s in d['services'] if s['name']=='$1'][0].get('status',{}).get('$2','')"; }
put()  { api -X PUT $H/api/services/$1 -d "$2"; }
act()  { api -X POST $H/api/services/$1/$2; }
on()   { docker exec $P-$1 "${@:2}"; }

echo "== https"
check "plain http redirects to https" sh -c "curl -s -o /dev/null -w '%{http_code} %{redirect_url}' http://127.0.0.1:$HUBPORT/x?y=1 | grep -qx '301 https://127.0.0.1:$HUBPORT/x?y=1'"
check "certificate covers hub hostname" sh -c "docker exec $P-hub openssl x509 -in /data/tls.crt -noout -ext subjectAltName | grep -q \"DNS:\$(docker exec $P-hub hostname)\""
docker exec $P-hub cat /data/tls.crt | docker exec -i $P-node1 sh -c 'cat > /tmp/hub.crt'
check "cert verifies when trusted (by hostname)" docker exec $P-node1 curl -sf --cacert /tmp/hub.crt -o /dev/null https://$(docker exec $P-hub hostname):8700/api/auth
check "certificate valid <= 825 days" sh -c "docker exec $P-hub openssl x509 -in /data/tls.crt -noout -checkend \$((826*86400)) | grep -q 'will expire'"
check "certificate reused after restart" sh -c "a=\$(docker exec $P-hub md5sum /data/tls.crt); docker exec $P-hub pkill -f 'servicehub --serve'; sleep 0.5; docker exec -d $P-hub servicehub --serve --tls --listen 0.0.0.0 --key /data/hub.key --config /data/config.json; sleep 1; test \"\$a\" = \"\$(docker exec $P-hub md5sum /data/tls.crt)\""

echo "== nodes and auth"
check "all 3 nodes online" test "$(api $H/api/state | jq_ "sum(n['online'] for n in d['nodes'])")" = 3
check "open while no password" test "$(code $H/api/state)" = 200
api -c jar -X POST $H/api/auth/password -d '{"new":"test-password"}' >/dev/null
check "after password set: state is the public view" test "$(curl -sk $H/api/state | jq_ "d.get('public')")" = True
check "...and changes need a login" test "$(code -X PUT $H/api/services/x -d '{}')" = 401
check "...settings too" test "$(code $H/api/settings)" = 401
check "basic auth works" test "$(code -u x:test-password $H/api/state)" = 200
KEY=$(curl -sk -b jar -H 'content-type: application/json' -X POST $H/api/keys -d '{"name":"test"}' | jq_ "d['key']")
AUTH=(-H "Authorization: Bearer $KEY")
check "API key works" test "$(code $H/api/state)" = 200
check "API key cannot manage keys" test "$(code $H/api/keys)" = 401

echo "== service lifecycle"
put web '{"node":"node1","cmd":"python3 -m http.server 8000 --directory /tmp","env":{"PYTHONUNBUFFERED":"1"},"properties":{"MemoryMax":"200M"}}' >/dev/null
check "start" test "$(act web start | jq_ "d['ok']")" = True
sleep 1
check "state active" test "$(state web state)" = active
check "unit named svchub-web.service" test "$(state web unit)" = svchub-web.service
check "runs as demo user" test "$(on node1 systemctl show -P User svchub-web)" = demo
check "env applied" sh -c "docker exec $P-node1 cat /proc/\$(docker exec $P-node1 systemctl show -P MainPID svchub-web)/environ | tr '\0' '\n' | grep -qx PYTHONUNBUFFERED=1"
check "property MemoryMax applied" test "$(on node1 systemctl show -P MemoryMax svchub-web)" = 209715200
check "service reachable from another container" docker exec $P-node2 curl -sf -o /dev/null http://node1:8000/
check "second start says already" test "$(act web start | jq_ "d.get('already')")" = True
check "logs come back" sh -c "curl -sk ${AUTH[*]@Q} '$H/api/services/web/logs?lines=20' | grep -q 'Started svchub-web'"
pid1=$(state web pid); act web restart >/dev/null; sleep 1
check "restart gives new pid" test "$(state web pid)" != "$pid1" -a "$(state web state)" = active
check "delete refused while running" test "$(code -X DELETE $H/api/services/web)" = 409
check "stop" test "$(act web stop | jq_ "d['status']['state']")" = inactive
check "unit gone after stop (transient)" test "$(on node1 systemctl show -P LoadState svchub-web)" = not-found
put link '{"node":"node1","cmd":"true","url":":8000/files"}' >/dev/null
check "url :port resolves to the node" test "$(api $H/api/state | jq_ "[s for s in d['services'] if s['name']=='link'][0]['link']")" = http://node1:8000/files
check "bad url rejected" test "$(code -X PUT $H/api/services/x -d '{"node":"node1","cmd":"true","url":"ftp://x"}')" = 400
check "delete when stopped" test "$(code -X DELETE $H/api/services/web)" = 200

echo "== commands and failures"
put quote "{\"node\":\"node2\",\"cmd\":\"sh -c 'echo \\\"a & b\\\" \\\"\$HOME\\\"; sleep 60'\"}" >/dev/null
act quote start >/dev/null; sleep 1
check "quoting passes through exactly" sh -c "docker exec $P-node2 journalctl -u svchub-quote -o cat | grep -qx 'a & b /home/demo'"
act quote stop >/dev/null
put crash '{"node":"node2","cmd":"sh -c \"echo boom; exit 3\"","properties":{"RestartSec":"1"}}' >/dev/null
check "crash on startup reported" test "$(act crash start | jq_ "d['ok']")" = False
sleep 3
check "crashing service is restarted by systemd" test "$(state crash restarts)" -ge 2
act crash stop >/dev/null
check "invalid name rejected" test "$(code -X PUT $H/api/services/Bad_Name -d '{"node":"node1","cmd":"true"}')" = 400
check "unknown node rejected" test "$(code -X PUT $H/api/services/x -d '{"node":"nope","cmd":"true"}')" = 400
check "unterminated quote rejected" test "$(code -X PUT $H/api/services/x -d '{"node":"node1","cmd":"echo \"oops"}')" = 400
put nouser '{"node":"node1","cmd":"true","user":"nosuchuser"}' >/dev/null
r=$(act nouser start)
check "bad user reported as error" test "$(echo "$r" | jq_ "d['ok']")" = False
check "error includes the reason" sh -c "echo ${r@Q} | grep -q 217/USER"
act nouser stop >/dev/null
on node3 sh -c 'printf "[Service]\nExecStart=/bin/sleep 1000\n" > /etc/systemd/system/svchub-real.service && systemctl daemon-reload'
put real '{"node":"node3","cmd":"true"}' >/dev/null
check "refuses unit that has a real unit file (start)" test "$(code -X POST $H/api/services/real/start)" = 409
on node3 systemctl start svchub-real
check "refuses unit that has a real unit file (stop)" test "$(code -X POST $H/api/services/real/stop)" = 409
check "real unit left running" test "$(on node3 systemctl is-active svchub-real)" = active

echo "== concurrency"
put par '{"node":"node3","cmd":"sleep 300"}' >/dev/null
for i in $(seq 10); do act par start >/dev/null & done; wait
check "10 parallel starts -> exactly one process" test "$(on node3 pgrep -c -f 'sleep 300$')" = 1
check "still active" test "$(state par state)" = active

echo "== readiness and stop checks"
health(){ state $1 health; }
now(){ date +%s.%N; }
put slow '{"node":"node1","cmd":"sh -c \"sleep 3; exec python3 -m http.server 8100\"","ready":{"http":":8100/","timeout":20}}' >/dev/null
act slow start >/dev/null
check "starting until ready check passes" test "$(health slow)" = starting
t0=$(now); r=$(api "$H/api/services/slow/wait?for=ready&timeout=30"); t1=$(now)
check "wait?for=ready returns when ready" test "$(echo "$r" | jq_ "d['ok'] and d['status']['health']")" = ready
check "...and not before the service was up (>=2 s)" python3 -c "import sys; sys.exit(not $t1-$t0 >= 2)"
put slow2 '{"node":"node1","cmd":"sh -c \"sleep 3; exec python3 -m http.server 8101\"","ready":{"http":":8101/"}}' >/dev/null
t0=$(now); r=$(act slow2 'start?wait=1'); t1=$(now)
check "start?wait=1 blocks until ready" test "$(echo "$r" | jq_ "d['ok'] and d['status']['health']")" = ready
check "...which took >=2.5 s" python3 -c "import sys; sys.exit(not $t1-$t0 >= 2.5)"
check "ready service actually serves" docker exec $P-node1 curl -sf -o /dev/null http://127.0.0.1:8101/

on node2 rm -f /tmp/okflag
put flag '{"node":"node2","cmd":"sleep 600","ready":{"cmd":"test -f /tmp/okflag && id -un | grep -qx demo"}}' >/dev/null
act flag start >/dev/null; sleep 2
check "script check: not ready while it fails" test "$(health flag)" = starting
on node2 touch /tmp/okflag; sleep 2
check "script check runs as service user, ready when exit 0" test "$(health flag)" = ready
on node2 rm /tmp/okflag; sleep 4.5
check "ready -> unhealthy after 3 failed checks" test "$(health flag)" = unhealthy
check "check error is reported" test -n "$(state flag checkError)"
on node2 touch /tmp/okflag; sleep 2
check "unhealthy -> ready when check passes again" test "$(health flag)" = ready
on node2 systemctl restart servicehub-agent; sleep 3
check "agent restart resumes the ready check" test "$(health flag)" = ready
act flag stop >/dev/null

put never '{"node":"node2","cmd":"sleep 600","ready":{"tcp":8199,"timeout":3}}' >/dev/null
r=$(act never 'start?wait=1')
check "never-ready service: start?wait=1 fails" test "$(echo "$r" | jq_ "d['ok']")" = False
check "...health is timeout" test "$(health never)" = timeout
act never stop >/dev/null

put crashy '{"node":"node1","cmd":"python3 -m http.server 8102","ready":{"http":":8102/"},"properties":{"RestartSec":"3"}}' >/dev/null
act crashy 'start?wait=1' >/dev/null
on node1 kill -9 "$(state crashy pid)"; sleep 1
check "after a crash: back to starting (not still ready)" test "$(health crashy)" = starting
check "...and ready again after systemd restarts it" test "$(api "$H/api/services/crashy/wait?for=ready&timeout=20" | jq_ "d['ok']")" = True
act crashy stop >/dev/null
put loop '{"node":"node1","cmd":"sh -c \"sleep 0.5; exit 1\"","ready":{"tcp":8105},"properties":{"RestartSec":"1"}}' >/dev/null
act loop start >/dev/null
check "wait gives up on a crash-looping service" sh -c "curl -sk ${AUTH[*]@Q} '$H/api/services/loop/wait?for=ready&timeout=30' | grep -q crash-looping"
act loop stop >/dev/null

put stubborn '{"node":"node2","cmd":"sh -c \"trap \\\"\\\" TERM; sh -c \\\"trap \\\\\\\"\\\\\\\" TERM; exec sleep 1001\\\" & exec sleep 1000\"","properties":{"TimeoutStopSec":"3"}}' >/dev/null
act stubborn start >/dev/null; sleep 1
check "stubborn service has 2 processes" test "$(on node2 pgrep -c -f 'sleep 100[01]$')" = 2
check "stop succeeds on a SIGTERM-ignoring service" test "$(act stubborn stop | jq_ "d['ok']")" = True
check "...and no process (child included) survives" test "$(on node2 pgrep -c -f 'sleep 100[01]$')" = 0

put portsvc '{"node":"node1","cmd":"python3 -m http.server 8103","ready":{"tcp":8103},"stopped":{"tcp":8103}}' >/dev/null
act portsvc 'start?wait=1' >/dev/null
check "stopped check: stop ok once port is closed" test "$(act portsvc stop | jq_ "d['ok']")" = True
docker exec -d $P-node1 python3 -m http.server 8104
put held '{"node":"node1","cmd":"sleep 600","stopped":{"tcp":8104,"timeout":2}}' >/dev/null
act held start >/dev/null
r=$(act held stop)
check "stopped check failing -> stop reports it" test "$(echo "$r" | jq_ "d['ok']")" = False
check "...with the reason" sh -c "echo ${r@Q} | grep -q 'still accepts'"
on node1 pkill -f 'http.server 8104'
check "wait?for=stopped ok when stopped" test "$(api "$H/api/services/portsvc/wait?for=stopped&timeout=5" | jq_ "d['ok']")" = True
check "bad check rejected (two kinds)" test "$(code -X PUT $H/api/services/x -d '{"node":"node1","cmd":"true","ready":{"tcp":1,"http":":1/"}}')" = 400
for s_ in slow slow2; do act $s_ stop >/dev/null; done

echo "== unit prefix setting"
act par stop >/dev/null   # nothing may run while the prefix changes
check "default prefix is svchub-" test "$(api $H/api/settings | jq_ "d['unitPrefix']")" = svchub-
put pfx '{"node":"node1","cmd":"sleep 600"}' >/dev/null
act pfx start >/dev/null
check "change refused while a service runs" test "$(code -X PUT $H/api/settings -d '{"unitPrefix":"lab-"}')" = 409
check "...and the error names it" sh -c "curl -sk ${AUTH[*]@Q} -X PUT $H/api/settings -d '{\"unitPrefix\":\"lab-\"}' | grep -q svchub-pfx.service"
act pfx stop >/dev/null
check "invalid prefix rejected" test "$(code -X PUT $H/api/settings -d '{"unitPrefix":"Bad_Prefix"}')" = 400
check "prefix without trailing dash rejected" test "$(code -X PUT $H/api/settings -d '{"unitPrefix":"lab"}')" = 400
check "change allowed when nothing runs" test "$(code -X PUT $H/api/settings -d '{"unitPrefix":"lab-"}')" = 200
act pfx start >/dev/null
check "new services use the new prefix" test "$(on node1 systemctl is-active lab-pfx.service)" = active
check "status reports the new unit" test "$(state pfx unit)" = lab-pfx.service
check "node running list uses the new prefix" test "$(api $H/api/state | jq_ "[n for n in d['nodes'] if n['name']=='node1'][0]['info']['running']")" = "['lab-pfx.service']"
act pfx stop >/dev/null
check "prefix matching a real unit (the agent's own) does not block a change" test "$(code -X PUT $H/api/settings -d '{"unitPrefix":"servicehub-"}')" = 200
check "...and that real unit is not listed as a running service" test "$(api $H/api/state | jq_ "[n for n in d['nodes'] if n['name']=='node1'][0]['info']['running']")" = "[]"
api -X PUT $H/api/settings -d '{"unitPrefix":"svchub-"}' >/dev/null
api -X DELETE $H/api/services/pfx >/dev/null
act par start >/dev/null   # for the node reboot test below

echo "== GPU conflicts"
gpus() { api -X PUT $H/api/nodes/$1/gpus -d "$2"; }
check "node GPUs saved" test "$(gpus node1 '{"gpus":["gpu A","gpu B"]}' | jq_ "d['gpus']")" = "['gpu A', 'gpu B']"
check "GPUs shown in state" test "$(api $H/api/state | jq_ "[n for n in d['nodes'] if n['name']=='node1'][0]['gpus']")" = "['gpu A', 'gpu B']"
check "unknown GPU rejected" test "$(code -X PUT $H/api/services/ga -d '{"node":"node1","cmd":"sleep 600","gpus":["gpu C"]}')" = 400
put ga   '{"node":"node1","cmd":"sleep 600","gpus":["gpu A"]}' >/dev/null
put gb   '{"node":"node1","cmd":"sleep 600","gpus":["gpu B"]}' >/dev/null
put gab  '{"node":"node1","cmd":"sleep 600","gpus":["gpu A","gpu B"]}' >/dev/null
put gnone '{"node":"node1","cmd":"sleep 600"}' >/dev/null
check "removing a GPU in use refused" test "$(code -X PUT $H/api/nodes/node1/gpus -d '{"gpus":["gpu A"]}')" = 409
act ga start >/dev/null; act gb start >/dev/null; act gnone start >/dev/null
check "services on different GPUs run together" test "$(state ga state) $(state gb state)" = "active active"
r=$(act gab start)
check "start stops every service sharing a GPU" test "$(echo "$r" | jq_ "d['stopped']")" = "['ga', 'gb']"
check "...they are stopped, it runs" test "$(state ga state) $(state gb state) $(state gab state)" = "inactive inactive active"
check "...a service without GPUs is left alone" test "$(state gnone state)" = active
check "start of a running service stops nothing" test "$(act gab start | jq_ "d.get('stopped')")" = None
r=$(act ga start)
check "start the other way round" test "$(echo "$r" | jq_ "d['stopped']") $(state gab state)" = "['gab'] inactive"
r=$(act gb restart)
check "restart with nothing sharing stops nothing" test "$(echo "$r" | jq_ "d['ok'], d.get('stopped')")" = "True None"
check "stop does not touch others" test "$(act gb stop | jq_ "d.get('stopped')") $(state ga state)" = "None active"
act gb start >/dev/null; act gab start >/dev/null; act ga start >/dev/null; act gb start >/dev/null
r=$(act gab restart)
check "restart stops the sharing services too" test "$(echo "$r" | jq_ "d['stopped']") $(state gab state)" = "['ga', 'gb'] active"
for s_ in ga gb gab gnone; do act $s_ stop >/dev/null; api -X DELETE $H/api/services/$s_ >/dev/null; done
gpus node1 '{"gpus":[]}' >/dev/null

echo "== start at boot"
gpus node3 '{"gpus":["gpu A"]}' >/dev/null
check "start at boot refused for a GPU service" test "$(code -X PUT $H/api/services/bootg -d '{"node":"node3","cmd":"sleep 600","gpus":["gpu A"],"autostart":true}')" = 400
put boot '{"node":"node3","cmd":"sleep 600","autostart":true}' >/dev/null
for i in $(seq 40); do [ "$(state boot state)" = active ] && break; sleep 1; done
check "hub starts an autostart service by itself" test "$(state boot state)" = active
act boot stop >/dev/null; sleep 1
docker exec $P-hub pkill -f 'servicehub --serve'; sleep 0.5
docker exec -d $P-hub servicehub --serve --tls --listen 0.0.0.0 --key /data/hub.key --config /data/config.json; sleep 22
check "...a manual stop survives a hub restart" test "$(state boot state)" = inactive
docker restart $P-node3 >/dev/null
for i in $(seq 60); do [ "$(state boot state)" = active ] && break; sleep 1; done
check "...and it starts again after its node reboots" test "$(state boot state)" = active
check "GPU start at boot allowed once enabled in settings" sh -c "curl -sk ${AUTH[*]@Q} -X PUT $H/api/settings -d '{\"unitPrefix\":\"svchub-\",\"autostartGPU\":true}' >/dev/null; test \$(curl -sk -o /dev/null -w '%{http_code}' ${AUTH[*]@Q} -X PUT $H/api/services/bootg -d '{\"node\":\"node3\",\"cmd\":\"sleep 600\",\"gpus\":[\"gpu A\"],\"autostart\":true}') = 200"
api -X PUT $H/api/settings -d '{"unitPrefix":"svchub-","autostartGPU":false}' >/dev/null
for s_ in boot bootg; do act $s_ stop >/dev/null; api -X DELETE $H/api/services/$s_ >/dev/null; done
gpus node3 '{"gpus":[]}' >/dev/null

echo "== port slots, templates, links, public view"
check "default slots 20 x 9000/19000" test "$(api $H/api/state | jq_ "d['slots']['count'], d['slots']['publicBase'], d['slots']['internalBase']")" = "20 9000 19000"
check "{{port}} without a slot rejected" test "$(code -X PUT $H/api/services/web -d '{"node":"node1","cmd":"sleep {{port}}"}')" = 400
check "unknown variable rejected" test "$(code -X PUT $H/api/services/web -d '{"node":"node1","cmd":"sleep {{nope}}"}')" = 400
check "slot out of range rejected" test "$(code -X PUT $H/api/services/web -d '{"node":"node1","slot":21,"cmd":"true"}')" = 400
check "built-in variable can't be redefined" test "$(code -X PUT $H/api/services/web -d '{"node":"node1","cmd":"true","vars":{"port":"1"}}')" = 400
put web '{"node":"node1","slot":3,"vars":{"dir":"/tmp"},"cmd":"/usr/bin/python3 -m http.server {{port}} --bind 127.0.0.1 --directory {{dir}}","ready":{"tcp":"{{port}}","timeout":20},"stopped":{"tcp":"{{port}}"}}' >/dev/null
r=$(act web start?wait=1)
check "templated service starts and its {{port}} ready check passes" test "$(echo "$r" | jq_ "d['ok'], d['status']['health']")" = "True ready"
check "...it listens on 127.0.0.1:19003" test "$(on node1 curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:19003/)" = 200
check "...the unit got the expanded command" sh -c "docker exec $P-node1 systemctl show -p ExecStart svchub-web.service | grep -q -- '--directory /tmp'"
check "...its link is the slot's public port" test "$(api $H/api/state | jq_ "[s for s in d['services'] if s['name']=='web'][0]['link']")" = "https://node1:9003/"
check "tcp check stored as the template" test "$(api $H/api/state | jq_ "[s for s in d['services'] if s['name']=='web'][0]['ready']['tcp']")" = "{{port}}"
check "slot taken on the same node rejected" test "$(code -X PUT $H/api/services/web2 -d '{"node":"node1","slot":3,"cmd":"true"}')" = 400
check "same slot on another node is fine" test "$(code -X PUT $H/api/services/web2 -d '{"node":"node2","slot":3,"cmd":"sleep 600"}')" = 200
check "link with a slot" test "$(code -X PUT $H/api/links/app -d '{"node":"node1","slot":2,"description":"permanent app"}')" = 200
check "...reserves it" test "$(code -X PUT $H/api/services/web3 -d '{"node":"node1","slot":2,"cmd":"true"}')" = 400
check "link with a URL and a label" test "$(code -X PUT $H/api/links/docs -d '{"url":"https://example.com/docs","label":"files"}')" = 200
check "link label over 64 characters rejected" test "$(code -X PUT $H/api/links/long -d "{\"url\":\"https://example.com/\",\"label\":\"$(printf 'x%.0s' $(seq 65))\"}")" = 400
check "link needs a slot or a URL" test "$(code -X PUT $H/api/links/bad -d '{"node":"node1"}')" = 400
check "links listed with their address" test "$(api $H/api/state | jq_ "[(l['name'], l['href']) for l in d['links']]")" = "[('app', 'https://node1:9002/'), ('docs', 'https://example.com/docs')]"
pub=$(curl -sk $H/api/state)
check "public view lists services with links" test "$(echo "$pub" | jq_ "[s['link'] for s in d['services'] if s['name']=='web'][0]")" = "https://node1:9003/"
check "...and links" test "$(echo "$pub" | jq_ "len(d['links'])")" = 2
check "...with their labels" test "$(echo "$pub" | jq_ "[l.get('label') for l in d['links']]")" = "[None, 'files']"
check "...but no commands, env, users or settings" test "$(echo "$pub" | jq_ "any(k in s for s in d['services'] for k in ('cmd','env','user','workdir','vars','ready')) or 'defaults' in d or 'unitPrefix' in d")" = False
check "public view can't start services" test "$(curl -sk -o /dev/null -w '%{http_code}' -X POST $H/api/services/web/stop)" = 401
check "settings: overlapping slot ranges rejected" test "$(code -X PUT $H/api/settings -d '{"unitPrefix":"svchub-","slots":{"count":20,"publicBase":9000,"internalBase":9010}}')" = 400
check "settings: shrinking below a used slot refused" test "$(code -X PUT $H/api/settings -d '{"unitPrefix":"svchub-","slots":{"count":2}}')" = 409
act web stop >/dev/null
for s_ in web web2; do api -X DELETE $H/api/services/$s_ >/dev/null; done
for l_ in app docs; do api -X DELETE $H/api/links/$l_ >/dev/null; done

echo "== node outages"
docker restart $P-node3 >/dev/null; sleep 4
check "agent back after node reboot" test "$(api $H/api/state | jq_ "[n for n in d['nodes'] if n['name']=='node3'][0]['online']")" = True
check "service gone after node reboot" test "$(state par state)" = inactive
on node2 systemctl stop servicehub-agent
check "node shown offline when agent stopped" test "$(api $H/api/state | jq_ "[n for n in d['nodes'] if n['name']=='node2'][0]['online']")" = False
check "start on offline node fails cleanly" test "$(code -X POST $H/api/services/quote/start)" = 502
on node2 systemctl start servicehub-agent; sleep 1
check "node back online" test "$(api $H/api/state | jq_ "[n for n in d['nodes'] if n['name']=='node2'][0]['online']")" = True

echo "== trust"
docker run -d --name $P-hub2 --network $NET --entrypoint sleep $P-img infinity >/dev/null
docker exec $P-hub2 sh -c 'mkdir -p /data && servicehub --keygen --key /data/hub.key >/dev/null 2>&1'
docker exec $P-hub cat /data/config.json | docker exec -i $P-hub2 sh -c 'cat > /data/config.json'
docker exec -d $P-hub2 servicehub --serve --listen 127.0.0.1 --key /data/hub.key --config /data/config.json; sleep 1
check "agents reject a hub with another key" test "$(docker exec $P-hub2 curl -s 127.0.0.1:8700/api/state | jq_ "sum(n['online'] for n in d['nodes'])")" = 0
check "agent rejects client without cert" sh -c "! docker exec $P-node2 curl -skf https://node1:8701/v1/info"
k1=$(on node1 servicehub-agent --pubkey --key /etc/servicehub/agent.key); k2=$(on node2 servicehub-agent --pubkey --key /etc/servicehub/agent.key)
docker exec $P-hub sed -i "s|$k1|$k2|" /data/config.json
check "hub rejects node with wrong key (impostor)" test "$(api $H/api/state | jq_ "[n for n in d['nodes'] if n['name']=='node1'][0]['online']")" = False

echo
echo "passed $pass, failed $fail"
[ $fail = 0 ]
