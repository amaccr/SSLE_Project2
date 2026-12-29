"""One BFT replica as a service (bft-01..04): the network around core.py.

  POST /request    a signed operator request, from the API; answers with this replica's signed reply
  POST /message    protocol messages from the other replicas
  GET  /entries    executed operations with their proof, for a replica that is catching up
  GET  /status     position, state digest and message counts (for tests and the demo)
  :9102/metrics    Prometheus

Configuration (JSON file, first argument): id, port, metrics_port, peers {id: "host:port"},
replica_keys {id: public}, operator_keys {name: public}, private_key, data_dir, fault_file, log_file.
A replica only holds its OWN private key.

fault_file simulates a compromised replica: "lie" or "silent". Only root in the container can write it;
nothing on the network can.
"""
import http.client
import json
import logging
import os
import queue
import socket
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import core

MAX_BODY = 1_000_000
QUEUE_SIZE = 5000

with open(sys.argv[1]) as f:
    CONFIG = json.load(f)
ID = CONFIG["id"]
PEERS = {int(i): addr for i, addr in CONFIG["peers"].items() if int(i) != ID}

try:
    from prometheus_client import Counter, Gauge, start_http_server
    SENT = Counter("ssle_bft_messages_sent_total", "Protocol messages sent", ["type"])
    CONFLICTS = Counter("ssle_bft_conflicting_votes_total", "Signed votes against the agreed request", ["peer"])
    EXECUTED = Gauge("ssle_bft_last_executed", "Last executed position")
    if CONFIG.get("metrics_port"):
        start_http_server(CONFIG["metrics_port"])
except ImportError:              # scaling runs with many local processes don't need Prometheus
    SENT = CONFLICTS = EXECUTED = None

logging.basicConfig(filename=CONFIG.get("log_file"), level=logging.INFO, format="%(message)s")
sent_counts = {}
count_lock = threading.Lock()


def log_event(event, **fields):
    logging.info(json.dumps({"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                             "host": socket.gethostname(), "app": "ssle-bft", "event": event, **fields}))
    if event == "conflicting_vote" and CONFLICTS:
        CONFLICTS.labels(str(fields["peer"])).inc()


def fault():
    try:
        with open(CONFIG["fault_file"]) as f:
            return f.read().strip() or None
    except OSError:
        return None


# --- Sending: one queue and one thread per peer, so a dead or slow peer never delays the others -------
def call(conn, method, path, body=None):
    conn.request(method, path, body, {"Content-Type": "application/json"})
    response = conn.getresponse()
    return json.loads(response.read() or b"null")


def sender(peer, q):
    conn = None
    while True:
        data = q.get()
        for _ in range(2):       # second try: the kept-alive connection may have been closed by the peer
            try:
                if conn is None:
                    conn = http.client.HTTPConnection(PEERS[peer], timeout=2)
                call(conn, "POST", "/message", data)
                break
            except (OSError, http.client.HTTPException, ValueError):
                conn = None


queues = {peer: queue.Queue(QUEUE_SIZE) for peer in PEERS}


def broadcast(msg):
    data, kind = json.dumps(msg).encode(), msg["body"]["type"]
    for q in queues.values():
        try:
            q.put_nowait(data)
        except queue.Full:       # peer down for long: drop, it will catch up from /entries
            pass
    with count_lock:
        sent_counts[kind] = sent_counts.get(kind, 0) + len(queues)
    if SENT:
        SENT.labels(kind).inc(len(queues))


# --- Persistence and catch-up -----------------------------------------------------------------------
LOG_PATH = os.path.join(CONFIG["data_dir"], "log.jsonl")
log_file = None                  # opened after the replay, so the replay doesn't write everything again


def persist(entry):
    if log_file:
        log_file.write(json.dumps(entry) + "\n")
        log_file.flush()
    if EXECUTED:
        EXECUTED.set(entry["seq"])


def load_log():
    try:
        with open(LOG_PATH) as f:
            for line in f:
                try:
                    replica.install([json.loads(line)])
                except ValueError:   # half-written last line after a crash
                    break
    except FileNotFoundError:
        pass
    # Rewrite from memory, so that a damaged tail is gone.
    with open(LOG_PATH + ".new", "w") as f:
        for entry in replica.log.values():
            f.write(json.dumps(entry) + "\n")
    os.replace(LOG_PATH + ".new", LOG_PATH)


def catch_up_loop():
    """Ask one peer at a time for what is missing: at start, and whenever messages show we are behind."""
    first, turn, peers = True, 0, sorted(PEERS)
    while peers:
        with replica.lock:
            before = replica.last_executed
            behind = any(seq > before for seq in replica.slots)
        if not first:
            time.sleep(1)
        if first or (behind and replica.last_executed == before):
            for _ in range(len(peers) if first else 1):
                peer, turn = peers[turn % len(peers)], turn + 1
                try:
                    conn = http.client.HTTPConnection(PEERS[peer], timeout=2)
                    replica.install(call(conn, "GET", f"/entries?after={replica.last_executed}"))
                    conn.close()
                except (OSError, http.client.HTTPException, ValueError, TypeError, AttributeError):
                    pass
        first = False


replica = core.Replica(
    ID, len(PEERS) + 1, core.load_private(CONFIG["private_key"]),
    {int(i): core.load_public(k) for i, k in CONFIG["replica_keys"].items()},
    {name: core.load_public(k) for name, k in CONFIG["operator_keys"].items()},
    broadcast, log_event, persist, fault)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"        # keep connections open between messages
    disable_nagle_algorithm = True
    wbufsize = -1                        # headers and body in one packet
    timeout = 60

    def answer(self, status, obj):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", 0))
            if not 0 < length <= MAX_BODY:
                raise ValueError
            body = json.loads(self.rfile.read(length))
        except ValueError:
            self.close_connection = True
            return self.answer(400, {"error": "bad request"})
        if self.path == "/message":
            replica.on_message(body)
            return self.answer(200, None)
        if self.path == "/request":
            if not replica.on_request(body):
                return self.answer(403, {"error": "not signed by a known operator, or not a valid operation"})
            reply = replica.signed_reply(body)
            return self.answer(200, reply) if reply else self.answer(504, {"error": "no agreement"})
        self.answer(404, {"error": "not found"})

    def do_GET(self):
        url = urlparse(self.path)
        if url.path == "/entries":
            try:
                after = max(0, int(parse_qs(url.query)["after"][0]))
            except (KeyError, ValueError):
                return self.answer(400, {"error": "bad request"})
            return self.answer(200, replica.entries_after(after))
        if url.path == "/status":
            with replica.lock:
                status = {"id": ID, "view": replica.view, "leader": replica.leader(),
                          "last_executed": replica.last_executed, "limits": dict(replica.state.limits),
                          "state": core.digest(replica.state.limits)[:12]}
            with count_lock:
                status["sent"] = dict(sent_counts)
            return self.answer(200, status)
        self.answer(404, {"error": "not found"})

    def log_message(self, *args):
        pass


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128


if __name__ == "__main__":
    os.makedirs(CONFIG["data_dir"], exist_ok=True)
    load_log()
    log_file = open(LOG_PATH, "a")
    for peer, q in queues.items():
        threading.Thread(target=sender, args=(peer, q), daemon=True).start()
    threading.Thread(target=catch_up_loop, daemon=True).start()
    log_event("started", id=ID, last_executed=replica.last_executed)
    Server(("0.0.0.0", CONFIG["port"]), Handler).serve_forever()
