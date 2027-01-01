#!/usr/bin/env bash
# Run one VPN worker in a disposable namespace; never change host OUTPUT/routes.
set -euo pipefail

if [[ "$#" -lt 2 || "$1" != "--" ]]; then
  echo "usage: $0 -- COMMAND [ARG ...]" >&2; exit 2
fi
shift
# Stdout belongs to the worker JSON protocol.
exec 3>&1 4<&0 1>&2
[[ "$(id -u)" == 0 ]] || { echo "[vpn-netns] must_run_as_root=true" >&2; exit 2; }
for cmd in ip iptables ip6tables sysctl flock; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "[vpn-netns] missing_command=$cmd" >&2; exit 2; }
done

# Serialize changes to the host forwarding setting and use only a free link/subnet.
umask 077
exec 9>/run/lock/geoip-vpn-netns.lock
flock -x -w 8 9
run_num=$$
attempt_num=1
suffix=$((run_num % 10000)); octet=$((suffix % 200 + 20))
ns="geoip-vpn-$run_num-$attempt_num"; host_if="gvrh$suffix"; ns_if="gvrn$suffix"
subnet="198.18.$octet.0/30"; host_ip="198.18.$octet.1"; ns_ip="198.18.$octet.2"
config_root=/etc/netns
mkdir -p "$config_root"
[[ -d "$config_root" && ! -L "$config_root" ]] || { echo "[vpn-netns] invalid_netns_config_root" >&2; exit 2; }
config="$config_root/$ns"

child=""; egress=""; old_forward=""
ns_created=0; veth_created=0; forward_out=0; forward_return=0; host_input=0; masquerade=0; forward_changed=0; config_created=0

cleanup() {
  rc=$?; failed=0; pids=""; pid=""
  trap - EXIT INT TERM; set +e
  echo "[vpn-netns] cleanup_started namespace=$ns"
  if [[ "$ns_created" == 1 ]]; then
    pids=$(ip netns pids "$ns" 2>/dev/null); [[ $? == 0 ]] || { failed=1; pids=""; }
    [[ -z "$child" ]] || kill -TERM "$child" 2>/dev/null || true
    while IFS= read -r pid; do
      [[ -z "$pid" ]] && continue
      [[ "$pid" =~ ^[0-9]+$ ]] || { failed=1; continue; }
      kill -TERM "$pid" 2>/dev/null || true
    done <<< "$pids"
    for _ in {1..10}; do
      pids=$(ip netns pids "$ns" 2>/dev/null); [[ $? == 0 ]] || { failed=1; break; }
      [[ -n "$pids" ]] || break
      sleep 0.1
    done
    while IFS= read -r pid; do
      [[ -z "$pid" ]] && continue
      [[ "$pid" =~ ^[0-9]+$ ]] || { failed=1; continue; }
      kill -KILL "$pid" 2>/dev/null || true
    done <<< "$pids"
    sleep 0.1
    pids=$(ip netns pids "$ns" 2>/dev/null); [[ $? == 0 && -z "$pids" ]] || { failed=1; echo "[vpn-netns] cleanup_processes_remaining=true" >&2; }
    if [[ -n "$child" ]]; then
      kill -KILL "$child" 2>/dev/null || true
      wait "$child" 2>/dev/null || true
      child=""
    fi
  fi
  if [[ "$host_input" == 1 ]]; then iptables -D INPUT -i "$host_if" -j DROP || failed=1; fi
  if [[ "$masquerade" == 1 ]]; then iptables -t nat -D POSTROUTING -s "$subnet" -o "$egress" -j MASQUERADE || failed=1; fi
  if [[ "$forward_out" == 1 ]]; then iptables -D FORWARD -i "$host_if" -o "$egress" -s "$subnet" -j ACCEPT || failed=1; fi
  if [[ "$forward_return" == 1 ]]; then iptables -D FORWARD -i "$egress" -o "$host_if" -d "$subnet" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT || failed=1; fi
  if [[ "$veth_created" == 1 ]]; then ip link del "$host_if" || failed=1; fi
  if [[ "$ns_created" == 1 ]]; then
    if ip netns del "$ns" 2>/dev/null; then ns_created=0; else failed=1; fi
  fi
  if [[ "$forward_changed" == 1 ]]; then sysctl -w "net.ipv4.ip_forward=$old_forward" >/dev/null || failed=1; fi
  if [[ "$config_created" == 1 ]]; then rm -f -- "$config/resolv.conf" || failed=1; rmdir -- "$config" || failed=1; fi
  echo "[vpn-netns] cleanup_completed namespace=$ns host_output_policy_untouched=true route_scope=namespace cleanup_failed=$failed"
  [[ "$failed" != 1 || "$rc" != 0 ]] || rc=1
  exit "$rc"
}

forward_signal() {
  sig=$1; code=$2; trap - INT TERM
  if [[ -n "$child" ]]; then
    echo "[vpn-netns] child_signal_forwarded signal=$sig pid=$child"
    kill -"$sig" "$child" 2>/dev/null || true
    ( sleep 10; kill -KILL "$child" 2>/dev/null || true ) >/dev/null 2>&1 & watchdog=$!
    wait "$child" 2>/dev/null || true
    kill "$watchdog" 2>/dev/null || true
    wait "$watchdog" 2>/dev/null || true
    child=""
  fi
  exit "$code"
}
trap cleanup EXIT
trap 'forward_signal INT 130' INT
trap 'forward_signal TERM 143' TERM

route=$(ip -4 route get 1.1.1.1)
egress=$(awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1);exit}}' <<< "$route")
[[ "$egress" =~ ^[a-zA-Z0-9_.:-]{1,15}$ ]] || { echo "[vpn-netns] unable_to_determine_host_ipv4_egress" >&2; exit 1; }
if ip route show "$subnet" | grep -q .; then echo "[vpn-netns] namespace_subnet_conflict subnet=$subnet" >&2; exit 1; fi
old_forward=$(sysctl -n net.ipv4.ip_forward)
[[ "$old_forward" == 0 || "$old_forward" == 1 ]] || { echo "[vpn-netns] invalid_ipv4_forward_state" >&2; exit 1; }
[[ ! -e "$config" && ! -L "$config" ]] || { echo "[vpn-netns] namespace_config_already_exists" >&2; exit 1; }
umask 077; mkdir -m 700 "$config"; config_created=1
printf 'nameserver 9.9.9.10\nnameserver 77.88.8.8\noptions timeout:4 attempts:2\n' > "$config/resolv.conf"
echo "[vpn-netns] setup_started namespace=$ns host_egress=$egress subnet=$subnet"
ip netns add "$ns"; ns_created=1
ip link add "$host_if" type veth peer name "$ns_if"; veth_created=1
ip link set "$ns_if" netns "$ns"
ip address add "$host_ip/30" dev "$host_if"
ip link set "$host_if" up
ip -n "$ns" address add "$ns_ip/30" dev "$ns_if"
ip -n "$ns" link set lo up
ip -n "$ns" link set "$ns_if" up
ip -n "$ns" route add default via "$host_ip"
ip netns exec "$ns" iptables -P OUTPUT ACCEPT
ip netns exec "$ns" ip6tables -P OUTPUT ACCEPT
iptables -I INPUT 1 -i "$host_if" -j DROP; host_input=1
if [[ "$old_forward" == 0 ]]; then
  forward_changed=1; sysctl -w net.ipv4.ip_forward=1 >/dev/null
fi
iptables -I FORWARD 1 -i "$host_if" -o "$egress" -s "$subnet" -j ACCEPT; forward_out=1
iptables -I FORWARD 1 -i "$egress" -o "$host_if" -d "$subnet" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT; forward_return=1
iptables -t nat -I POSTROUTING 1 -s "$subnet" -o "$egress" -j MASQUERADE; masquerade=1
echo "[vpn-netns] setup_completed namespace=$ns host_output_policy_untouched=true host_default_route_untouched=true"
ip netns exec "$ns" "$@" >&3 3>&- 9>&- <&4 & child=$!
set +e; wait "$child"; child_status=$?; set -e
child=""; exit "$child_status"
