#!/usr/bin/env bash
# Starts a local 3-node cluster, writes data, kills the leader, and shows failover.
set -u
cd "$(dirname "$0")/.."
D=$(mktemp -d); PIDS=()
trap 'kill ${PIDS[@]} 2>/dev/null; rm -rf "$D"' EXIT
for i in 0 1 2; do
  peers=""; for j in 0 1 2; do [ $i != $j ] && peers+="n$j=127.0.0.1:$((7100+j)),"; done
  ./bin/kvnode -id n$i -http 127.0.0.1:$((8100+i)) -raft 127.0.0.1:$((7100+i)) -peers "${peers%,}" -data "$D/n$i" 2>"$D/n$i.log" &
  PIDS+=($!)
done
leader() { for i in 0 1 2; do curl -s --max-time 1 127.0.0.1:$((8100+i))/status | grep -q '"Role":"leader"' && echo $i && return; done; }
until L=$(leader) && [ -n "$L" ]; do sleep 0.2; done
echo "leader is n$L"
curl -s -X PUT -d hello 127.0.0.1:$((8100+L))/kv/greeting -o /dev/null -w "PUT greeting=hello -> %{http_code}\n"
echo "killing leader n$L"; kill -9 ${PIDS[$L]}
sleep 1.5; until N=$(leader) && [ -n "$N" ]; do sleep 0.2; done
echo "new leader is n$N; GET greeting -> $(curl -s 127.0.0.1:$((8100+N))/kv/greeting)"
