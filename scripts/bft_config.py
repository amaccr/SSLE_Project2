"""Prints the configuration of one BFT participant, taking from the key file only what that one may know.

  bft_config.py replica <keys.json> <id> <port> <0=addr:port,1=addr:port,...>
  bft_config.py client  <keys.json> <url>
"""
import json
import sys

role, path, *args = sys.argv[1:]
with open(path) as f:
    keys = json.load(f)
replica_keys = {i: k["public"] for i, k in keys["replicas"].items()}

if role == "replica":
    me, port, peers = args
    config = {"id": int(me), "port": int(port), "metrics_port": 9102, "data_dir": "/var/lib/ssle-bft",
              "log_file": "/var/log/ssle/bft.log", "fault_file": "/etc/ssle-bft/fault",
              "peers": dict(p.split("=") for p in peers.split(",")),
              "private_key": keys["replicas"][me]["private"], "replica_keys": replica_keys,
              "operator_keys": {o: k["public"] for o, k in keys["operators"].items()}}
else:
    config = {"url": args[0], "user": "alice", "password": "Sunrise-Tuesday-42",
              "private_key": keys["operators"]["alice"]["private"], "replica_keys": replica_keys}
print(json.dumps(config))
