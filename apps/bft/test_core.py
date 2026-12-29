"""Protocol tests without network:  python3 -m unittest test_core -v"""
import random
import unittest
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import core


class Cluster:
    def __init__(self, n=4, seed=1):
        keys = {i: Ed25519PrivateKey.generate() for i in range(n)}
        self.operator = Ed25519PrivateKey.generate()
        self.public = {i: k.public_key() for i, k in keys.items()}
        self.faults, self.wire, self.sent, self.events = {}, [], 0, []
        self.random = random.Random(seed)
        self.f = (n - 1) // 3
        self.replicas = {
            i: core.Replica(i, n, keys[i], self.public, {"alice": self.operator.public_key()},
                            lambda m, i=i: self.broadcast(i, m),
                            lambda name, i=i, **k: self.events.append((i, name, k)),
                            fault=lambda i=i: self.faults.get(i)) for i in keys}

    def broadcast(self, sender, msg):
        for i in self.replicas:
            if i != sender:
                self.wire.append((i, msg))
                self.sent += 1

    def deliver(self):
        while self.wire:                 # random order: the protocol can't depend on arrival order
            to, msg = self.wire.pop(self.random.randrange(len(self.wire)))
            self.replicas[to].on_message(msg)

    def request(self, kind="set", key=None, **op):
        op = {"type": kind, "sensor": "t1", "id": uuid.uuid4().hex, **op}
        return core.sign(key or self.operator, {"operator": "alice", "op": op})

    def run(self, request):
        for r in self.replicas.values():
            r.on_request(request)
        self.deliver()
        replies = [r.signed_reply(request, 0) for r in self.replicas.values()]
        return core.accept(replies, request, self.public, self.f)[0]


class Tests(unittest.TestCase):
    def test_agreement_and_message_count(self):
        for n, expected in ((4, 24), (7, 84), (10, 180)):
            c = Cluster(n)
            self.assertEqual(c.run(c.request(limit=30))["limit"], 30)
            self.assertEqual(c.sent, expected)          # 2n(n-1)

    def test_any_arrival_order_gives_the_same_state(self):
        for seed in range(30):
            c = Cluster(seed=seed)
            for limit in (10, 20, 30):
                request = c.request(limit=limit)
                for r in c.replicas.values():
                    r.on_request(request)
            c.deliver()
            self.assertEqual(len({core.digest(r.state.limits) for r in c.replicas.values()}), 1)

    def test_one_lying_follower_is_tolerated_and_identified(self):
        for seed in range(30):
            c = Cluster(seed=seed)
            c.faults[3] = "lie"
            self.assertEqual(c.run(c.request(limit=30))["limit"], 30)
            self.assertEqual(c.run(c.request("get"))["limit"], 30)
            self.assertEqual({k["peer"] for i, name, k in c.events if name == "conflicting_vote" and i != 3}, {3})

    def test_one_silent_follower_is_tolerated(self):
        c = Cluster()
        c.faults[2] = "silent"
        self.assertEqual(c.run(c.request(limit=30))["limit"], 30)

    def test_two_silent_followers_stop_the_system(self):
        c = Cluster()
        c.faults.update({2: "silent", 3: "silent"})
        self.assertIsNone(c.run(c.request(limit=30)))

    def test_two_colluding_liars_deceive_the_client(self):
        c = Cluster()                                    # beyond f = 1: this is the documented failure
        c.run(c.request(limit=30))
        c.faults.update({2: "lie", 3: "lie"})
        self.assertEqual(c.run(c.request("get"))["limit"], 999)

    def test_forged_request_is_refused(self):
        c = Cluster()
        forged = c.request(key=Ed25519PrivateKey.generate(), limit=99)
        self.assertIsNone(c.run(forged))
        self.assertTrue(all(r.last_executed == 0 for r in c.replicas.values()))

    def test_repeated_request_runs_once_and_expected_detects_a_change(self):
        c = Cluster()
        first = c.request(limit=30)
        c.run(first)
        self.assertTrue(c.run(c.request(limit=40, expected=30))["ok"])
        self.assertFalse(c.run(c.request(limit=50, expected=30))["ok"])
        c.run(first)
        self.assertEqual(c.run(c.request("get"))["limit"], 40)

    def test_catch_up_needs_a_real_proof(self):
        c = Cluster()
        c.run(c.request(limit=30))
        entries = c.replicas[0].entries_after(0)
        fresh = Cluster()
        fresh.replicas[1].replica_keys, fresh.replicas[1].operator_keys = c.public, {"alice": c.operator.public_key()}
        forged = [{**entries[0], "request": c.request(limit=99)}]
        fresh.replicas[1].install(forged)
        self.assertEqual(fresh.replicas[1].last_executed, 0)
        fresh.replicas[1].install(entries)
        self.assertEqual(fresh.replicas[1].state.limits, {"t1": 30})


if __name__ == "__main__":
    unittest.main()
