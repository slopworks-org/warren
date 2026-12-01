#!/usr/bin/env python3
"""Compare release server binaries through their HTTPS control plane using isolated SQLite fixtures.

Use two release warren-server paths for alternating measurements, or one for a baseline.
Each sample uses a fresh process and database copy. The primary scenarios are paired sites
and one dense group. Service rotations and overlapping groups are supplementary cases.
"""

import argparse
import base64
import collections
import contextlib
import hashlib
import http.client
import ipaddress
import json
from pathlib import Path
import secrets
import shutil
import signal
import socket
import sqlite3
import ssl
import statistics
import subprocess
import tempfile
import time


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def configure(root):
    port = free_port()
    plain = free_port()
    while port == plain:
        plain = free_port()
    cfg = root / "server.toml"
    cfg.write_text(
        f'domain="localhost"\ndata_dir={json.dumps(str(root / "data"))}\n'
        f'listen_http="127.0.0.1:{plain}"\nlisten_https="127.0.0.1:{port}"\n'
        '[tls]\nmode="self-signed"\n[wireguard]\nbackend="none"\n[update]\ncheck=false\n'
    )
    return cfg, port


def seed(binary, cfg, root, size, shape):
    dense = shape in ("dense", "overlapping")
    data = root / "data"
    subprocess.run(
        [binary, "--config", cfg, "create-admin", "admin", "--password-stdin"],
        input=secrets.token_urlsafe(24) + "\n", text=True, capture_output=True, check=True,
    )
    token = secrets.token_urlsafe(32)
    addr = int(ipaddress.IPv4Address("10.77.0.1"))
    with sqlite3.connect(data / "warren.db") as db:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("INSERT INTO api_tokens(user_id,name,token_hash,created_at) VALUES(1,'bench',?,1)",
                   (hashlib.sha256(token.encode()).hexdigest(),))
        groups = 16 if shape == "overlapping" else (1 if dense else size // 2)
        db.executemany("INSERT INTO device_groups(id,user_id,name,created_at) VALUES(?,1,?,1)",
                       ((i + 2, f"site-{i + 1}") for i in range(groups)))
        devices = []
        for i in range(1, size + 1):
            key = base64.b64encode(hashlib.sha256(f"bench-peer-{i}".encode()).digest()).decode()
            devices.append((i, f"peer-{i}", key, str(ipaddress.IPv4Address(addr + i))))
        db.executemany(
            "INSERT INTO devices(id,user_id,name,public_key,address,kind,created_at) VALUES(?,1,?,?,?,'agent',1)",
            devices,
        )
        db.executemany("INSERT INTO device_group_members(group_id,device_id) VALUES(?,?)",
                       ((2 if dense else 2 + (i - 1) // 2, i) for i in range(1, size + 1)))
        if shape == "overlapping":
            db.executemany("INSERT INTO device_group_members(group_id,device_id) VALUES(?,?)",
                           ((g, i) for g in range(3, 2 + groups) for i in range(1, size + 1)))
        db.executemany("INSERT INTO acl_rules(src,dst,ports,created_at) VALUES(?,'device:1','tcp:22',1)",
                       ((f"group:{g}",) for g in range(2, 2 + groups, 16)))
        if shape == "rotated services":
            # SQLite retains policy references when a service retires. One current service
            # and sixteen predecessors share a fleet-wide TCP rule, as after repeated rotation.
            for peer in range(size, size + 17):
                if peer != size:
                    public = base64.b64encode(hashlib.sha256(f"retired-{peer}".encode()).digest()).decode()
                    db.execute("INSERT INTO devices(id,user_id,name,public_key,address,kind,created_at) "
                               "VALUES(?,1,'previous service',?,?,'manual',1)",
                               (peer, public, str(ipaddress.IPv4Address(addr + size + 1))))
                db.execute("INSERT INTO acl_rules(src,dst,ports,created_at) VALUES('any',?,'tcp:443',1)",
                           (f"device:{peer}",))
                if peer != size:
                    db.execute("DELETE FROM devices WHERE id=?", (peer,))
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []
    data.rename(root / "seed")
    return token


class Admin:
    def __init__(self, port, token):
        # Both endpoints of this connection belong to the temporary local fixture.
        self.conn = http.client.HTTPSConnection("localhost", port, context=ssl._create_unverified_context(),
                                                timeout=300)
        self.headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

    def request(self, method, path, body=None):
        data = None if body is None else json.dumps(body)
        start = time.perf_counter_ns()
        self.conn.request(method, "/api/v1" + path, data, self.headers)
        response = self.conn.getresponse()
        raw = response.read()
        elapsed = (time.perf_counter_ns() - start) / 1e6
        if response.status != 200:
            raise RuntimeError(f"{method} {path}: HTTP {response.status}, {raw[:160]!r}")
        return elapsed, json.loads(raw)


@contextlib.contextmanager
def serve(binary, cfg, port, token):
    with tempfile.TemporaryFile() as log:
        proc = subprocess.Popen([binary, "--config", cfg, "run"], stdout=log, stderr=log)
        admin = Admin(port, token)
        try:
            until = time.monotonic() + 300
            while proc.poll() is None and time.monotonic() < until:
                try:
                    admin.request("GET", "/me")
                    break
                except (ConnectionError, OSError):
                    admin.conn.close()
                    time.sleep(0.01)
            else:
                log.seek(0)
                raise RuntimeError(f"server did not start: {log.read()[-1200:]!r}")
            yield admin
        finally:
            admin.conn.close()
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise


def sample(binary, root, port, token):
    data = root / "data"
    shutil.copytree(root / "seed", data)
    evidence = []
    with serve(binary, root / "server.toml", port, token) as admin:
        # Keep one TLS connection. Timing starts at request write and ends after the entire body is read.
        reads = [admin.request("GET", "/devices/1") for _ in range(16)]
        expected = reads[0][1]
        assert expected["id"] == 1 and expected["enabled"] and 2 in expected["group_ids"]
        assert all(result == expected for _, result in reads)
        evidence.append(expected)
        edits = []
        for enabled in (False, True):
            elapsed, reply = admin.request("PATCH", "/devices/1", {"enabled": enabled})
            edits.append(elapsed)
            state = admin.request("GET", "/devices/1")[1]
            assert state["enabled"] == enabled
            evidence.extend((reply, state))
        rule = {"src": "device:1", "dst": "group:2", "ports": "udp:53"}
        add, created = admin.request("POST", "/acl", rule)
        rid = created["id"]
        persisted = admin.request("GET", "/acl")[1]
        assert any(row["id"] == rid and all(row[k] == v for k, v in rule.items()) for row in persisted)
        remove, deleted = admin.request("DELETE", f"/acl/{rid}")
        assert all(row["id"] != rid for row in admin.request("GET", "/acl")[1])
        evidence.extend((rid, deleted))
    with sqlite3.connect(data / "warren.db") as db:
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
        evidence.append(db.execute("SELECT action,target,details FROM audit ORDER BY id").fetchall())
    shutil.rmtree(data)
    return {"lookup": statistics.mean(t for t, _ in reads),
            "device edit": statistics.mean(edits), "ACL edit": statistics.mean([add, remove])}, evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", nargs="?", type=Path)
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--sizes", type=int, nargs="+", default=[8, 256, 4096, 16384])
    parser.add_argument("--dense", type=int, default=256, help="size of the all-in-one-group control, zero to omit")
    parser.add_argument("--rotated", type=int, nargs="*", default=[16384, 32768], help="sizes of the service-rotation capacity sweep")
    parser.add_argument("--overlap", type=int, default=0, help="optional density stress with 16 shared groups")
    parser.add_argument("--output", type=Path, help="save every request-batch sample in milliseconds as JSON")
    args = parser.parse_args()
    scenarios = [(size, "paired") for size in args.sizes]
    if args.dense:
        scenarios.append((args.dense, "dense"))
    scenarios.extend((size, "rotated services") for size in args.rotated)
    if args.overlap:
        scenarios.append((args.overlap, "overlapping"))
    if args.rounds < 1 or any(n < 2 or n > 65532 or n % 2 for n, _ in scenarios):
        parser.error("supply positive rounds and even sizes from 2 through 65532")
    binaries = {"base": args.baseline.resolve()}
    if args.candidate:
        binaries["head"] = args.candidate.resolve()
    rows = []
    for size, shape in scenarios:
        scenario = f"{shape} {size}"
        with tempfile.TemporaryDirectory(prefix="warren-bench-") as work:
            root = Path(work)
            cfg, port = configure(root)
            token = seed(binaries["base"], cfg, root, size, shape)
            previous = None
            for i in range(args.rounds):
                order = list(binaries) if i % 2 == 0 else list(reversed(binaries))
                for label in order:
                    times, evidence = sample(binaries[label], root, port, token)
                    if previous is not None:
                        assert previous == evidence, f"inconsistent response or final database in {scenario}"
                    previous = evidence
                    rows.append({"scenario": scenario, "binary": label, "round": i + 1, "ms": times})
                    print(scenario, label, i + 1, {k: round(v, 3) for k, v in times.items()}, flush=True)
                    if args.output:
                        args.output.write_text(json.dumps(rows, indent=2) + "\n")
    if args.candidate:
        ratios, primary = [], []
        groups = collections.defaultdict(lambda: collections.defaultdict(list))
        for row in rows:
            for name, value in row["ms"].items():
                groups[row["scenario"], name][row["binary"]].append(value)
        print("scenario,operation,baseline median ms,candidate median ms,speedup")
        for (scenario, name), samples in groups.items():
            base, head = (statistics.median(samples[b]) for b in binaries)
            ratios.append(base / head)
            if scenario.startswith(("paired", "dense")):
                primary.append(base / head)
            print(f"{scenario},{name},{base:.4f},{head:.4f},{base/head:.2f}")
        print(f"paired and dense median {statistics.median(primary):.2f}x, maximum {max(primary):.2f}x")
        print(f"including supplementary workloads: median {statistics.median(ratios):.2f}x, maximum {max(ratios):.2f}x")


if __name__ == "__main__":
    main()
