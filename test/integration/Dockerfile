# Test image: Ubuntu with systemd as PID 1, both Service Hub binaries, and a
# "demo" user. Node containers run the agent under systemd; the hub container
# just runs the hub binary.
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq && apt-get install -y -qq systemd systemd-sysv python3 curl iproute2 openssl >/dev/null \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m demo \
 && systemctl mask systemd-logind.service getty.target console-getty.service
COPY servicehub servicehub-agent /usr/local/bin/
COPY agent.service /etc/systemd/system/servicehub-agent.service
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
