"""The operator's client (client-02.inet): signs alarm-limit operations and checks the answers.

  limit_client.py set boiler-1 80             change a limit
  limit_client.py set boiler-1 90 --expected 80   only if nobody changed it meanwhile
  limit_client.py get boiler-1 --show         what each replica answered
  limit_client.py get boiler-1 --trust 3      WITHOUT the mechanism: believe replica 3 alone
  limit_client.py get boiler-1 --repeat 50    latency
Configuration: client.json next to this file (url, user, password, private_key, replica_keys).
"""
import argparse
import http.cookiejar
import json
import pathlib
import statistics
import sys
import time
import urllib.error
import urllib.request
import uuid

import core

CONFIG = json.loads((pathlib.Path(__file__).parent / "client.json").read_text())
KEYS = {int(i): core.load_public(k) for i, k in CONFIG["replica_keys"].items()}
F = (len(KEYS) - 1) // 3
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def post(path, obj):
    req = urllib.request.Request(CONFIG["url"] + path, json.dumps(obj).encode(),
                                 {"Content-Type": "application/json"})
    with opener.open(req, timeout=15) as response:
        return json.load(response)


def run(op, show_all):
    request = core.sign(core.load_private(CONFIG["private_key"]),
                        {"operator": CONFIG["user"], "op": {**op, "id": uuid.uuid4().hex}})
    start = time.monotonic()
    try:
        replies = post("/limits" + ("?all=1" if show_all else ""), request)["replies"]
    except urllib.error.HTTPError as e:
        if e.code != 504:
            raise
        replies = []
    return request, replies, (time.monotonic() - start) * 1000


def main():
    p = argparse.ArgumentParser()
    p.add_argument("type", choices=["set", "get"])
    p.add_argument("sensor")
    p.add_argument("limit", nargs="?", type=float)
    p.add_argument("--expected", type=float)
    p.add_argument("--trust", type=int, metavar="REPLICA")
    p.add_argument("--show", action="store_true")
    p.add_argument("--repeat", type=int, default=1)
    a = p.parse_args()
    op = {"type": a.type, "sensor": a.sensor}
    if a.type == "set":
        if a.limit is None:
            p.error("set needs a limit")
        op["limit"] = a.limit
        if a.expected is not None:
            op["expected"] = a.expected

    post("/login", {"username": CONFIG["user"], "password": CONFIG["password"]})
    times, failures, result = [], 0, None
    for i in range(a.repeat):
        if i:
            time.sleep(0.11)             # stay under nginx's 10 requests/s per address
        request, replies, ms = run(op, a.show or a.trust is not None)
        result, votes = core.accept(replies, request, KEYS, F)
        times.append(ms)
        failures += result is None

    if a.trust is not None:
        told = [r["body"]["result"] for r in replies
                if r["body"].get("replica") == a.trust and core.verify(KEYS[a.trust], r)]
        print(f"WITHOUT BFT, believing replica {a.trust} alone:", json.dumps(told[0]) if told else "no answer")
        return
    if a.show:
        for answer, who in sorted(votes.items(), key=lambda v: -len(v[1])):
            print(f"  replicas {who}: {answer}")
        silent = sorted(set(KEYS) - {r for who in votes.values() for r in who})
        if silent:
            print(f"  replicas {silent}: no valid answer")
    if a.repeat > 1:
        q = statistics.quantiles(times, n=20)
        print(f"{a.repeat} operations, {failures} without agreement; "
              f"latency ms: median {statistics.median(times):.1f}, p95 {q[18]:.1f}, max {max(times):.1f}")
    if result is None:
        sys.exit(f"NO AGREEMENT: fewer than {F + 1} matching signed replies")
    print("ACCEPTED:", json.dumps(result))


if __name__ == "__main__":
    main()
