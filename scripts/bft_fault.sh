#!/usr/bin/env bash
# Simulates compromised BFT replicas (assumed breach: we don't show HOW they were taken over).
#   ./scripts/bft_fault.sh lie 3        replica 3 lies (votes and answers); several ids allowed: lie 2 3
#   ./scripts/bft_fault.sh silent 2 3   replicas 2 and 3 stop answering
#   ./scripts/bft_fault.sh off          every replica honest again
#   ./scripts/bft_fault.sh reset        off + restart all replicas. Needed after MORE than f failures: unfinished
#                                       positions stay stuck, because votes are not re-sent (no view change yet)
#   ./scripts/bft_fault.sh status       position and state of every replica
# Replica ids start at 0: replica 3 is bft-04.
set -euo pipefail
SITE=opo
in_replica() { local id=$1; shift; incus exec "bft-0$((id + 1))" --project "$SITE" -- "$@"; }

mode=${1:-status}; shift || true
case $mode in
    lie|silent) [ $# -gt 0 ] || { sed -n '2,10p' "$0"; exit 1; }
                for id in "$@"; do in_replica "$id" sh -c "echo $mode > /etc/ssle-bft/fault"; echo "replica $id: $mode"; done ;;
    off)        for id in 0 1 2 3; do in_replica "$id" rm -f /etc/ssle-bft/fault & done; wait; echo "all replicas honest" ;;
    reset)      for id in 0 1 2 3; do
                    in_replica "$id" sh -c 'systemctl stop ssle-bft; rm -f /etc/ssle-bft/fault' &
                done; wait                       # all stopped first: no replica may keep an old position
                for id in 0 1 2 3; do in_replica "$id" systemctl start ssle-bft & done; wait
                echo "all replicas honest and restarted" ;;
    status)     for id in 0 1 2 3; do
                    in_replica "$id" python3 -c 'import urllib.request as u; print(u.urlopen("http://localhost:6000/status", timeout=3).read().decode())'
                done ;;
    *)          sed -n '2,10p' "$0"; exit 1 ;;
esac
