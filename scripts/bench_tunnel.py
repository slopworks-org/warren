#!/usr/bin/env python3
"""Compare route publication and the unchanged-config deadline over a real WireGuard connection.

With --delivery-size, time an HTTPS device rename through receipt of its new directory by a VPN peer.
Run inside a disposable privileged Linux container with iproute2, wireguard-tools, nftables and curl.
"""

import argparse
import concurrent.futures
import contextlib
import os
from pathlib import Path
import shutil
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import threading
import time

from bench_control import configure, seed, serve


def run(*args, stdin=None):
    return subprocess.run(args, input=stdin, text=True, capture_output=True, check=True, timeout=15).stdout


@contextlib.contextmanager
def peer(key, hub, port):
    # The kernel keeps the WireGuard UDP socket in its birth namespace. Moving only
    # the peer interface gives the client its own routing table and a loopback underlay.
    name = f"wb{os.getpid()}"
    run("ip", "netns", "add", name)
    try:
        run("ip", "link", "add", name, "type", "wireguard")
        try:
            run("ip", "link", "set", name, "netns", name)
        except BaseException:
            run("ip", "link", "del", name)
            raise
        run("ip", "netns", "exec", name, "wg", "set", name, "private-key", str(key),
            "peer", hub, "allowed-ips", "10.77.0.0/16", "endpoint", f"127.0.0.1:{port}")
        run("ip", "-n", name, "addr", "add", "10.77.0.2/16", "dev", name)
        run("ip", "-n", name, "link", "set", name, "up")
        yield name
    finally:
        run("ip", "netns", "del", name)


def control(ns, path):
    text = run("ip", "netns", "exec", ns, "curl", "--silent", "--show-error", "--noproxy", "*",
               "--max-time", "8", "--write-out", "\n%{http_code} %{time_total}", f"http://10.77.0.1:19876{path}")
    body, result = text.rsplit("\n", 1)
    status, elapsed = result.split()
    return int(status), body, float(elapsed)


CONFIG = "/agent/v1/config?route_pages=true"


def directory(ns):
    status, text, _ = control(ns, CONFIG)
    assert status == 200 and "route_next=end\n" in text
    return text


def fields(body):
    return dict(line.split("=", 1) for line in body.splitlines())


def peers(body):
    return [line.split(" ", 2)[1:] for line in body.splitlines() if line.startswith("route_peer=")]


def firewall():
    return run("nft", "-n", "list", "table", "inet", "warren")


def frame(binary, root, port, token, client_key, server_pub, wg_port):
    data = root / "data"
    shutil.copytree(root / "seed", data)
    evidence = []
    with serve(binary, root / "server.toml", port, token) as admin, peer(client_key, server_pub, wg_port) as ns:
        original = directory(ns)
        assert [row[0] for row in peers(original)] == ["10.77.0.3", "10.77.0.4", "10.77.0.5", "10.77.0.8"]
        evidence.extend((original, firewall()))
        with sqlite3.connect(data / "warren.db") as db:
            db.execute("UPDATE devices SET name='new edge' WHERE id=2")
        assert admin.request("GET", "/devices/2")[1]["name"] == "new edge"
        assert directory(ns) == original
        admin.request("PATCH", "/devices/4", {"enabled": True})
        committed = directory(ns)
        assert ["10.77.0.3", "new edge"] in peers(committed)
        old_rev = fields(original)["route_revision"]
        assert control(ns, "/agent/v1/routes?revision=" + old_rev)[0] == 409
        evidence.append(committed)

        # One destination becomes port-only and another disappears in a single group change.
        ready = threading.Barrier(7)

        def read():
            ready.wait(timeout=10)
            return directory(ns)

        with concurrent.futures.ThreadPoolExecutor(6) as pool:
            reads = [pool.submit(read) for _ in range(6)]
            ready.wait(timeout=10)
            admin.request("PATCH", "/groups/3", {"device_ids": [3, 4]})
            after = directory(ns)
            assert all(job.result() in (committed, after) for job in reads)
        assert [row[0] for row in peers(after)] == ["10.77.0.3", "10.77.0.4", "10.77.0.8"]
        assert fields(committed)["route_revision"] != fields(after)["route_revision"]
        version = fields(after)["version"]
        status, body, elapsed = control(ns, CONFIG + f"&v={version}&wait=1")
        assert (status, body) == (304, "") and elapsed >= 1, (status, elapsed)
        evidence.extend((after, firewall()))
    # Reconnect on a fresh handshake after restarting the server on the same durable state.
    with serve(binary, root / "server.toml", port, token), peer(client_key, server_pub, wg_port) as ns:
        assert directory(ns) == after
        evidence.append(firewall())
    shutil.rmtree(data)
    return evidence, elapsed



def delivery(binary, root, port, token, client_key, server_pub, wg_port):
    data = root / "data"
    shutil.copytree(root / "seed", data)
    evidence, durations = [], []
    with serve(binary, root / "server.toml", port, token) as admin:
        # Wait until this site's pair is installed in the kernel before measuring convergence.
        deadline = time.monotonic() + 120
        while True:
            result = subprocess.run(["nft", "get", "element", "inet", "warren", "allow_all",
                                     "{", "10.77.0.2", ".", "10.77.0.3", "}"], capture_output=True)
            if result.returncode == 0:
                break
            if time.monotonic() >= deadline:
                raise RuntimeError(f"kernel policy was not ready: {result.stderr!r}")
            time.sleep(0.05)
        with peer(client_key, server_pub, wg_port) as ns:
            previous = directory(ns)
            for name in ("renamed edge A", "renamed edge B"):
                start = time.perf_counter_ns()
                admin.request("PATCH", "/devices/2", {"name": name})
                current = directory(ns)
                durations.append((time.perf_counter_ns() - start) / 1e6)
                assert ["10.77.0.3", name] in peers(current)
                assert fields(previous)["route_revision"] != fields(current)["route_revision"]
                assert [row[0] for row in peers(current)] == [row[0] for row in peers(previous)]
                evidence.append(current)
                previous = current
    with sqlite3.connect(data / "warren.db") as db:
        assert db.execute("SELECT name FROM devices WHERE id=2").fetchone() == ("renamed edge B",)
    shutil.rmtree(data)
    return evidence, statistics.mean(durations)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--delivery-size", type=int, help="time HTTPS rename through peer-visible delivery on a rotated-service fleet")
    parser.add_argument("--private-netns", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("rounds must be positive")
    if args.delivery_size is not None and (not 2 <= args.delivery_size <= 65532 or args.delivery_size % 2):
        parser.error("delivery size must be an even number from 2 through 65532")
    if not args.private_netns:
        # Keep the hub's nftables table, WireGuard interface and forwarding settings
        # inside this run even if another Warren service is active on the machine.
        os.execvp("unshare", ["unshare", "--mount", "--net", "--propagation", "private",
                              sys.executable, "-B", __file__, "--private-netns", *sys.argv[1:]])
    run("ip", "link", "set", "lo", "up")
    binaries = {"base": args.baseline.resolve(), "head": args.candidate.resolve()}
    with tempfile.TemporaryDirectory(prefix="warren-wire-") as work:
        root = Path(work)
        cfg, port = configure(root)
        token = seed(binaries["base"], cfg, root, args.delivery_size or 8,
                     "rotated services" if args.delivery_size else "paired")
        wg_port = 27818
        cfg.write_text(cfg.read_text().replace('backend="none"', f'backend="kernel"\nport={wg_port}\n'
                                               'control_port=19876\ninterface="warrenbench"'))
        client_key = root / "client.key"
        client_key.write_text(run("wg", "genkey"))
        client_key.chmod(0o600)
        client_pub = run("wg", "pubkey", stdin=client_key.read_text()).strip()
        for filename in ("wg.key", "cookie.key"):
            key = root / "seed" / filename
            key.write_text(run("wg", "genkey"))
            key.chmod(0o600)
        server_pub = run("wg", "pubkey", stdin=(root / "seed/wg.key").read_text()).strip()
        with sqlite3.connect(root / "seed/warren.db") as db:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("UPDATE devices SET public_key=? WHERE id=1", (client_pub,))
            if not args.delivery_size:
                db.execute("INSERT INTO users(id,username,password_hash,role_id,created_at) "
                           "SELECT 2,'other',password_hash,'user',1 FROM users WHERE id=1")
                db.execute("UPDATE devices SET user_id=2 WHERE id IN (7,8)")
                db.execute("UPDATE device_groups SET user_id=2 WHERE id=5")
                db.execute("INSERT INTO device_group_members VALUES(3,1)")
                db.executemany("INSERT INTO acl_rules(src,dst,ports,created_at) VALUES(?,?,?,1)", [
                    ("group:2", "device:3", "tcp:443"), ("device:1", "device:7", "udp:53,tcp:80"),
                    ("device:1", "device:7", "tcp:80"), ("any", "device:99", ""), ("user:2", "device:1", ""),
                ])
        reference, samples = None, {"base": [], "head": []}
        for i in range(args.rounds):
            for label in list(binaries) if i % 2 == 0 else list(reversed(binaries)):
                measure = delivery if args.delivery_size else frame
                result, elapsed = measure(binaries[label], root, port, token, client_key, server_pub, wg_port)
                if reference is not None:
                    assert reference == result, "wire or firewall state differs"
                reference = result
                samples[label].append(elapsed)
                units = "ms to peer" if args.delivery_size else "s to unchanged 304"
                print(label, f"round {i+1}, {elapsed:.6f} {units}", flush=True)
        a, b = (statistics.median(samples[label]) for label in binaries)
        if args.delivery_size:
            print(f"peer-visible change, median {a:.3f} ms / {b:.3f} ms = {a/b:.2f}x")
        else:
            print(f"median {a:.6f}s / {b:.6f}s = {a/b:.4f}x; 1-second contract bounds speedup at {a:.4f}x")


if __name__ == "__main__":
    main()
