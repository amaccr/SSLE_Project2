# SSLE_Project2

Attack tolerance on a pure-Incus lab (SSLE, Universidade de Aveiro). It extends
[Project 1](https://github.com/amaccr/SSLE_Project1), which detects attacks and responds to them. Here the
service keeps giving correct answers while part of it is compromised.

| Fault | Mechanism | Status |
|---|---|---|
| A server that lies (Byzantine) | 4 replicas agree on every change to a sensor's alarm limit (PBFT, f=1) | normal case working; no leader replacement yet |
| A stolen foothold and credentials (APT) | Moving Target Defense: rotate the APIs and their credentials | not started |

## Build
Needs the Project 1 lab running (Prometheus, Wazuh, `inet`).
```bash
./scripts/build.sh site opo        # the whole site; safe to run again
./scripts/build.sh bft opo         # only the replicas' code
./scripts/build.sh host-exporter   # asks for sudo
./scripts/build.sh host-agent      # asks for sudo
```
The script refuses to rebuild `core`, `avr` and `lis`, which belong to Project 1.

## Try the BFT attack
```bash
op() { incus exec client-02 --cwd /opt/operator -- python3 limit_client.py "$@"; }
op set boiler-1 80
./scripts/bft_fault.sh lie 3       # replica 3 (bft-04) starts lying
op get boiler-1 --trust 3          # without BFT: believes the liar
op get boiler-1 --show             # with BFT
./scripts/bft_fault.sh off
```

## Layout
| Path | What |
|---|---|
| `apps/bft/` | Agreement core, replica service, operator client, tests |
| `apps/api/`, `apps/db/` | Portal API and schema (from Project 1, extended) |
| `scripts/` | Lab build, simulated faults, the APT attack |
| `docs/faults/` | Working notes per fault |
| `docs/naming.md` | Naming scheme |
| `images/` | Evidence |
