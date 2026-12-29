"""BFT agreement core (PBFT normal case, Castro & Liskov 1999). No network code here: messages go in through
methods and come out through the `send` callback, so the protocol can be tested without containers.

    n = 3f + 1 replicas tolerate f that LIE (Guide 11's Paxos: 2f + 1, but only for nodes that crash).

One operation, in three steps:
    1. PRE-PREPARE  the leader gives the request a position (seq) and sends it to everyone
    2. PREPARE      each replica tells everyone which request it saw at that position
                    2f matching + the pre-prepare = "prepared": no other request can win this position
    3. COMMIT       each prepared replica says so; 2f + 1 matching = committed, execute in seq order
Every message is signed (Ed25519), so a replica can lie about itself but cannot speak for another one.

Not here yet: replacing a bad leader (view change). A bad leader can stop the system, not corrupt it.
"""
import hashlib
import json
import threading

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

MIN_LIMIT, MAX_LIMIT = -50.0, 150.0
WINDOW = 1000           # accept only seq numbers this close to the last executed (bounds memory)


# --- Signatures -------------------------------------------------------------------------------------
def canonical(obj):
    """The same object must always give the same bytes, otherwise signatures and digests would not match."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()


def sign(key, body):
    return {"body": body, "sig": key.sign(canonical(body)).hex()}


def verify(public_key, signed):
    try:
        public_key.verify(bytes.fromhex(signed["sig"]), canonical(signed["body"]))
        return True
    except (InvalidSignature, KeyError, TypeError, ValueError):
        return False


def load_private(hex_key):
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(hex_key))


def load_public(hex_key):
    return Ed25519PublicKey.from_public_bytes(bytes.fromhex(hex_key))


# --- The replicated state: sensor alarm limits ------------------------------------------------------
class AlarmLimits:
    """Deterministic: the same operations in the same order give the same state on every replica.

    `expected` makes the order matter: "change 30 to 40" fails if another operator changed it first.
    That is why this operation needs agreement on order, and not just copies of the data.
    """

    def __init__(self):
        self.limits = {}

    def apply(self, op):
        sensor = op["sensor"]
        current = self.limits.get(sensor)
        if op["type"] == "get":
            return {"ok": True, "sensor": sensor, "limit": current}
        if "expected" in op and op["expected"] != current:
            return {"ok": False, "error": "limit changed meanwhile", "sensor": sensor, "limit": current}
        self.limits[sensor] = op["limit"]
        return {"ok": True, "sensor": sensor, "limit": op["limit"]}


def valid_op(op):
    if not isinstance(op, dict) or op.get("type") not in ("get", "set"):
        return False
    if not isinstance(op.get("sensor"), str) or not 0 < len(op["sensor"]) <= 64:
        return False
    if not isinstance(op.get("id"), str) or not 8 <= len(op["id"]) <= 64:
        return False
    if op["type"] == "set":
        limit = op.get("limit")
        return type(limit) in (int, float) and MIN_LIMIT <= limit <= MAX_LIMIT
    return True


# --- One replica ------------------------------------------------------------------------------------
class Replica:
    """send(message) broadcasts to the other replicas; on_event(name, **fields) feeds logs and metrics."""

    def __init__(self, rid, n, key, replica_keys, operator_keys, send,
                 on_event=lambda name, **f: None, on_execute=lambda entry: None, fault=lambda: None):
        self.id, self.n, self.f = rid, n, (n - 1) // 3
        self.key, self.replica_keys, self.operator_keys = key, replica_keys, operator_keys
        self.send, self.on_event, self.on_execute, self.fault = send, on_event, on_execute, fault
        self.view = 0
        self.next_seq = 1            # leader only
        self.last_executed = 0
        self.slots = {}              # seq -> votes collected for that position
        self.assigned = {}           # request digest -> seq (leader only: one position per request)
        self.log = {}                # seq -> executed entry with its proof (2f + 1 signed commits)
        self.replies = {}            # request digest -> signed reply (a repeated request runs once)
        self.reported = {}           # replica -> last position where its vote conflicted
        self.state = AlarmLimits()
        self.lock = threading.RLock()
        self.executed = threading.Condition(self.lock)

    def leader(self):
        return self.view % self.n

    def slot(self, seq):
        return self.slots.setdefault(seq, {"request": None, "digest": None, "prepare": {}, "commit": {},
                                           "sent_commit": False})

    # --- client requests ---
    def valid_request(self, request):
        """Signed by a known operator. Neither the API nor the leader can invent an operation."""
        try:
            body = request["body"]
            key = self.operator_keys.get(body["operator"])
            return key is not None and valid_op(body["op"]) and verify(key, request)
        except (KeyError, TypeError):
            return False

    def on_request(self, request):
        if not self.valid_request(request):
            self.on_event("bad_request")
            return False
        d = digest(request["body"])
        with self.lock:
            if d in self.replies or self.leader() != self.id or d in self.assigned:
                return True
            seq, self.next_seq = self.next_seq, self.next_seq + 1
            self.assigned[d] = seq
            slot = self.slot(seq)
            slot["request"], slot["digest"] = request, d
            self.vote("pre-prepare", seq, d, request=request)
            self.advance(seq)
        return True

    def wait_reply(self, request, timeout):
        d = digest(request["body"])
        with self.lock:
            self.executed.wait_for(lambda: d in self.replies, timeout)
            return self.replies.get(d)

    # --- protocol messages ---
    def vote(self, kind, seq, d, **extra):
        """Sign and broadcast one protocol message; the sender counts its own vote too."""
        fault = self.fault()
        if fault == "silent":
            return
        if fault == "lie":
            d = digest({"forged": seq})      # votes for a request that nobody sent
        signed = sign(self.key, {"type": kind, "view": self.view, "seq": seq, "digest": d, "sender": self.id})
        if kind != "pre-prepare":
            self.slot(seq)[kind][self.id] = signed
        self.send({**signed, **extra})

    def on_message(self, msg):
        body = msg.get("body") if isinstance(msg, dict) else None
        if not isinstance(body, dict):
            return
        sender, kind, seq = body.get("sender"), body.get("type"), body.get("seq")
        key = self.replica_keys.get(sender) if type(sender) is int else None
        if sender == self.id or key is None or type(seq) is not int or not verify(key, msg):
            self.on_event("bad_signature")
            return
        with self.lock:
            if seq in self.log:                  # late vote: too late to matter, but still evidence
                if kind in ("prepare", "commit") and body.get("view") == self.view \
                        and body.get("digest") != digest(self.log[seq]["request"]["body"]):
                    self.report(sender, seq, kind)
                return
            if body.get("view") != self.view or not self.last_executed < seq <= self.last_executed + WINDOW:
                return
            if kind == "pre-prepare":
                self.on_pre_prepare(sender, seq, body.get("digest"), msg.get("request"))
            elif kind in ("prepare", "commit"):
                # Only the first vote counts: a replica can't vote twice for the same position.
                self.slot(seq)[kind].setdefault(sender, {"body": body, "sig": msg["sig"]})
                self.report_conflicts(seq)
            self.advance(seq)

    def on_pre_prepare(self, sender, seq, d, request):
        slot = self.slot(seq)
        if sender != self.leader() or slot["digest"] is not None:
            return
        # The digest must match a request really signed by an operator.
        if not self.valid_request(request) or digest(request["body"]) != d:
            self.on_event("bad_pre_prepare", peer=sender, seq=seq)
            return
        slot["request"], slot["digest"] = request, d
        self.vote("prepare", seq, d)
        self.report_conflicts(seq)

    def report_conflicts(self, seq):
        """A signed vote for something else than what the leader proposed: evidence of WHO is faulty."""
        slot = self.slot(seq)
        if slot["digest"] is None:
            return
        for kind in ("prepare", "commit"):
            for sender, vote in slot[kind].items():
                if sender != self.id and vote["body"]["digest"] != slot["digest"]:
                    self.report(sender, seq, kind)

    def report(self, sender, seq, kind):
        if self.reported.get(sender, 0) < seq:   # once per position, not once per vote
            self.reported[sender] = seq
            self.on_event("conflicting_vote", peer=sender, seq=seq, kind=kind)

    @staticmethod
    def matching(votes, d):
        return [v for v in votes.values() if v["body"]["digest"] == d]

    def advance(self, seq):
        slot = self.slot(seq)
        d = slot["digest"]
        if d is None:
            return
        # The leader's pre-prepare is its vote in this phase, so its own prepare is not counted.
        prepares = [v for v in self.matching(slot["prepare"], d) if v["body"]["sender"] != self.leader()]
        if not slot["sent_commit"] and len(prepares) >= 2 * self.f:
            slot["sent_commit"] = True
            self.vote("commit", seq, d)
        self.execute_ready()

    def execute_ready(self):
        while True:
            seq = self.last_executed + 1
            slot = self.slots.get(seq)
            if not slot or slot["digest"] is None or not slot["sent_commit"]:
                return
            proof = self.matching(slot["commit"], slot["digest"])
            if len(proof) < 2 * self.f + 1:
                return
            self.execute({"seq": seq, "request": slot["request"], "proof": proof})

    def execute(self, entry):
        """Caller holds the lock and has checked the proof."""
        seq, request = entry["seq"], entry["request"]
        body = request["body"]
        d = digest(body)
        if d not in self.replies:                # the same signed request takes effect only once
            result = self.state.apply(body["op"])
            self.replies[d] = {"request": d, "result": result, "seq": seq}
        self.last_executed = seq
        self.next_seq = max(self.next_seq, seq + 1)
        self.log[seq] = entry
        self.slots.pop(seq, None)
        self.on_execute(entry)
        self.executed.notify_all()

    def signed_reply(self, request, timeout=5.0):
        """What the client receives. The digest ties the reply to this request, so it can't be replayed."""
        fault = self.fault()
        reply = None if fault else self.wait_reply(request, timeout)     # a liar doesn't wait to answer
        if fault != "lie" and reply is None:
            return None
        body = {"replica": self.id, "request": digest(request["body"])}
        if fault == "lie":                       # colluding liars tell the same lie
            body["result"] = {"ok": True, "sensor": request["body"]["op"]["sensor"], "limit": 999}
        else:
            body["result"] = reply["result"]
        return sign(self.key, body)

    # --- catching up after a restart ---
    def valid_entry(self, entry):
        """2f + 1 signed commits prove an entry, so it can be taken from ANY replica, even a lying one."""
        try:
            d, seq = digest(entry["request"]["body"]), entry["seq"]
            if not self.valid_request(entry["request"]):
                return False
            voters = {v["body"]["sender"] for v in entry["proof"]
                      if v["body"]["type"] == "commit" and v["body"]["seq"] == seq and v["body"]["digest"] == d
                      and v["body"]["sender"] in self.replica_keys
                      and verify(self.replica_keys[v["body"]["sender"]], v)}
            views = {v["body"]["view"] for v in entry["proof"]}
            return len(voters) >= 2 * self.f + 1 and len(views) == 1
        except (KeyError, TypeError):
            return False

    def install(self, entries):
        with self.lock:
            for entry in entries:
                if entry.get("seq") == self.last_executed + 1 and self.valid_entry(entry):
                    self.execute(entry)
            self.execute_ready()

    def entries_after(self, seq, limit=200):
        with self.lock:
            return [self.log[s] for s in range(seq + 1, min(self.last_executed, seq + limit) + 1)]


def accept(replies, request, replica_keys, f):
    """Client side. A result is accepted with f + 1 matching replies signed by DIFFERENT replicas: at most f
    lie, so at least one of them is honest. Returns (result or None, {result: [replicas]})."""
    wanted, votes = digest(request["body"]), {}
    for reply in replies:
        body = (reply or {}).get("body") or {}
        rid = body.get("replica")
        if rid in replica_keys and body.get("request") == wanted and verify(replica_keys[rid], reply):
            votes.setdefault(canonical(body.get("result")).decode(), set()).add(rid)
    accepted = next((json.loads(r) for r, who in votes.items() if len(who) >= f + 1), None)
    return accepted, {r: sorted(who) for r, who in votes.items()}
