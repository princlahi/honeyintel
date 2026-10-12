#!/usr/bin/env bash
# honeyintel - block NEW outbound connections from the honeypot containers.
#
# Docker cannot publish ports from an "internal" network, so the sensors sit on
# a normal bridge network (172.30.53.0/24) and the dashboard on another
# (172.30.54.0/24). These rules, in the DOCKER-USER chain, drop any connection
# *initiated* from those subnets while replies to inbound connections
# (ESTABLISHED/RELATED) still flow. The engine container has no network at all.
#
# A logged drop here means something inside a container tried to reach out -
# treat it as a possible compromise of the honeypot itself.
#
#   docker-egress-block.sh apply | remove | status
#
# Installed as a systemd unit by deploy/systemd/honeyintel-egress.service.

set -euo pipefail

SUBNETS="${HONEYINTEL_SUBNETS:-172.30.53.0/24 172.30.54.0/24}"
ACTION="${1:-apply}"
TAG="honeyintel-egress"

[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
iptables -L DOCKER-USER -n >/dev/null 2>&1 || iptables -N DOCKER-USER

rules_for() {
  local subnet="$1"
  echo "-s $subnet -m conntrack --ctstate NEW -m limit --limit 6/min -m comment --comment $TAG -j LOG --log-prefix ${TAG}: "
  echo "-s $subnet -m conntrack --ctstate NEW -m comment --comment $TAG -j DROP"
}

case "$ACTION" in
  apply)
    for subnet in $SUBNETS; do
      # insert in reverse so LOG ends up before DROP at the top of the chain
      mapfile -t rules < <(rules_for "$subnet")
      for (( i=${#rules[@]}-1; i>=0; i-- )); do
        # shellcheck disable=SC2086
        iptables -C DOCKER-USER ${rules[$i]} 2>/dev/null || iptables -I DOCKER-USER 1 ${rules[$i]}
      done
    done
    echo "egress blocked for: $SUBNETS"
    ;;
  remove)
    for subnet in $SUBNETS; do
      while read -r rule; do
        # shellcheck disable=SC2086
        while iptables -C DOCKER-USER $rule 2>/dev/null; do iptables -D DOCKER-USER $rule; done
      done < <(rules_for "$subnet")
    done
    echo "egress rules removed"
    ;;
  status)
    iptables -L DOCKER-USER -v -n --line-numbers
    ;;
  *)
    echo "usage: $0 apply|remove|status" >&2
    exit 2
    ;;
esac
