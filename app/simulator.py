"""VXLAN leaf-switch ARP suppression simulation.

Models two leaf switches (one VTEP per VNI) sharing an underlay network:

* each leaf keeps an ARP binding table *per VNI* -- lookups and broadcasts
  never cross VNI boundaries;
* on a table miss the leaf starts a single in-flight probe per (VNI, ip):
  concurrent queries for the same address share that one broadcast
  ("single flight"), so one VNI-wide broadcast can answer every waiter;
* a small "broadcast suppression hold-off" leaves room for an inbound
  binding advertisement: if a valid advertisement arrives *before* the
  broadcast is emitted, the probe answers directly and no ARP broadcast
  is sent at all;
* every binding carries a monotonically increasing version. Rebinding an
  address bumps the version, so late advertisements/replies carrying an
  old version are recognized and discarded;
* once a new binding is installed, queries still inside their per-query
  deadline are answered immediately with the new MAC.
"""

from __future__ import annotations

import threading
import time
import uuid
from dataclasses import dataclass, field

VNIS = (10010, 10020)

# Static / pre-learned entries on each leaf (version 0). Everything else
# has to be learned through an ARP probe or an inbound advertisement.
STATIC_ENTRIES = {
    10010: {"10.0.10.1": "02:00:0a:00:0a:01"},
    10020: {"10.0.10.1": "02:00:0a:00:14:01"},
}

# Hosts reachable through the underlay. The same 10.0.10.42 exists in both
# VNIs on purpose (overlapping tenant address space), with different MACs.
HOST_REGISTRY = {
    10010: {
        "10.0.10.42": "02:00:0a:00:0a:2a",
        "10.0.10.77": "02:00:0a:00:0a:4d",
    },
    10020: {
        "10.0.10.42": "02:00:0a:00:14:2a",
        "10.0.10.88": "02:00:0a:00:14:58",
    },
}

DEFAULT_QUERY_TIMEOUT_MS = 3000
DEFAULT_AD_DELAY_MS = 120
DEFAULT_REPLY_DELAY_MS = 250
DEFAULT_HOLDOFF_MS = 300
MAX_QUERY_TIMEOUT_MS = 10000

MAC_OCTETS = "0123456789abcdefABCDEF"


def valid_mac(mac: str) -> bool:
    """Loose EUI-48 check, e.g. 02:00:0a:00:0a:2a."""
    parts = mac.split(":")
    if len(parts) != 6:
        return False
    return all(len(p) == 2 and p[0] in MAC_OCTETS and p[1] in MAC_OCTETS
               for p in parts)


@dataclass
class Binding:
    mac: str
    version: int
    source: str
    learned_at: float


@dataclass
class Probe:
    """One in-flight ARP resolution for a (VNI, ip), shared by all waiters."""

    vni: int
    ip: str
    version: int
    holdoff_ms: int
    broadcast_sent: bool = False
    holdoff_timer: threading.Timer | None = None
    waiters: list[threading.Event] = field(default_factory=list)
    result: Binding | None = None
    done: bool = False

    def subscribe(self) -> threading.Event:
        ev = threading.Event()
        self.waiters.append(ev)
        return ev

    def finish(self, binding: Binding | None) -> None:
        self.done = True
        self.result = binding
        if self.holdoff_timer is not None:
            self.holdoff_timer.cancel()
        for ev in self.waiters:
            ev.set()


class Network:
    """Simulated underlay: delivers advertisements and ARP replies with delay."""

    def __init__(self, sim: "Simulator") -> None:
        self.sim = sim
        self.timers: list[threading.Timer] = []
        self._lock = threading.Lock()

    def _schedule(self, delay_ms: int, fn, args=()) -> None:
        timer = threading.Timer(max(delay_ms, 0) / 1000.0, fn, args)
        timer.daemon = True
        with self._lock:
            self.timers.append(timer)
        timer.start()

    def cancel_all(self) -> None:
        with self._lock:
            timers, self.timers = self.timers, []
        for timer in timers:
            timer.cancel()

    def send_advertisement(self, vni: int, ip: str, mac: str, version: int) -> None:
        """A host's gratuitous binding advertisement heading for the leaf."""
        delay = self.sim.config["ad_delay_ms"]
        self.sim.log_event(
            "network", f"通告进入 underlay：VNI {vni} {ip} -> {mac} "
            f"(v{version})，约 {delay}ms 后送达")

        def deliver() -> None:
            self.sim.learn(vni, ip, mac, version, source="advertisement")

        self._schedule(delay, deliver)

    def send_broadcast_reply(self, vni: int, ip: str, version: int) -> None:
        """The ARP broadcast reached the remote host, which now replies."""
        host = self.sim.hosts[vni].get(ip)
        if host is None:
            # Unknown address: nobody answers, waiters run into their deadline.
            self.sim.log_event(
                "network", f"VNI {vni} 对 {ip} 的广播无人应答")
            return
        delay = self.sim.config["reply_delay_ms"]
        self.sim.log_event(
            "network", f"远端主机 {ip} 生成 ARP 应答 (v{version})，"
            f"约 {delay}ms 后送达叶交换机")
        self._schedule(
            delay,
            self.sim.learn,
            (vni, ip, host["mac"], version, "broadcast_reply"),
        )


class Simulator:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.config = {
            "query_timeout_ms": DEFAULT_QUERY_TIMEOUT_MS,
            "ad_delay_ms": DEFAULT_AD_DELAY_MS,
            "reply_delay_ms": DEFAULT_REPLY_DELAY_MS,
            "holdoff_ms": DEFAULT_HOLDOFF_MS,
        }
        # vni -> ip -> Binding
        self.tables: dict[int, dict[str, Binding]] = {}
        # vni -> ip -> Probe (single-flight registry)
        self.probes: dict[int, dict[str, Probe]] = {v: {} for v in VNIS}
        self.hosts: dict[int, dict[str, dict]] = {}
        self.counters: dict[int, dict[str, int]] = {}
        self.events: list[dict] = []
        self.queries: list[dict] = []
        self.net = Network(self)
        self.reset()

    # ------------------------------------------------------------------ utils
    def log_event(self, kind: str, message: str) -> None:
        with self.lock:
            self.events.append({"ts": time.time(), "kind": kind, "message": message})
            # Keep the in-memory timeline bounded.
            if len(self.events) > 500:
                del self.events[:-500]

    def reset(self) -> None:
        """Restore initial topology and drop all pending network traffic."""
        with self.lock:
            self.net.cancel_all()
            # Wake any queries still waiting on retired probes; they will
            # record a timeout rather than sleeping through their deadline.
            for entries in self.probes.values():
                for probe in entries.values():
                    probe.finish(None)
            self.tables = {
                vni: {
                    ip: Binding(mac=mac, version=0, source="static",
                                learned_at=time.time())
                    for ip, mac in entries.items()
                }
                for vni, entries in STATIC_ENTRIES.items()
            }
            self.probes = {v: {} for v in VNIS}
            self.hosts = {
                vni: {ip: {"mac": mac, "version": 0}
                      for ip, mac in entries.items()}
                for vni, entries in HOST_REGISTRY.items()
            }
            self.counters = {
                vni: {"broadcasts": 0, "stale_discarded": 0,
                      "queries": 0, "timeouts": 0, "proxied": 0}
                for vni in VNIS
            }
            self.events.clear()
            self.queries.clear()
            self.log_event("system", "演练环境已重置为初始拓扑")

    # ------------------------------------------------------------- control API
    def set_config(self, **updates) -> dict:
        with self.lock:
            for key, value in updates.items():
                if key not in self.config:
                    raise ValueError(f"未知配置项 {key}")
                value = int(value)
                if value < 0 or value > MAX_QUERY_TIMEOUT_MS:
                    raise ValueError(
                        f"{key} 需在 0..{MAX_QUERY_TIMEOUT_MS}ms 之间")
                self.config[key] = value
            return dict(self.config)

    def rebind(self, vni: int, ip: str, new_mac: str) -> dict:
        """Rebind an existing host address to a new MAC.

        The host registry updates immediately and a new-version
        advertisement is injected into the underlay; the leaf table only
        changes when that advertisement (or a fresher reply) is learned.
        """
        if vni not in self.hosts or ip not in self.hosts[vni]:
            raise ValueError(f"VNI {vni} 内没有主机 {ip}，无法改绑")
        if not valid_mac(new_mac):
            raise ValueError("MAC 地址格式应为 6 个两位十六进制，冒号分隔")
        with self.lock:
            host = self.hosts[vni][ip]
            old_mac = host["mac"]
            if new_mac.lower() == old_mac.lower():
                raise ValueError("新 MAC 与当前绑定相同，无需改绑")
            host["version"] += 1
            host["mac"] = new_mac
            version = host["version"]
            self.log_event(
                "host",
                f"VNI {vni} 主机 {ip} 改绑：{old_mac} -> {new_mac} (v{version})")
        # Delivery is scheduled outside the lock; it re-enters via learn().
        self.net.send_advertisement(vni, ip, new_mac, version)
        return {"vni": vni, "ip": ip, "old_mac": old_mac,
                "new_mac": new_mac, "version": version}

    def inject_advertisement(self, vni: int, ip: str,
                             mac: str | None = None,
                             version: int | None = None,
                             delay_ms: int | None = None) -> dict:
        """Inject a gratuitous ARP / host advertisement into the underlay.

        Mirrors a host coming online or moving: the packet carries the
        registry's current version by default. An explicit stale version
        can be supplied to test discard behavior.
        """
        if vni not in self.hosts:
            raise ValueError(f"未知 VNI {vni}")
        host = self.hosts[vni].get(ip)
        if host is None:
            raise ValueError(f"VNI {vni} 内没有主机 {ip}，无法注入通告")
        mac = mac or host["mac"]
        if not valid_mac(mac):
            raise ValueError("MAC 地址格式应为 6 个两位十六进制，冒号分隔")
        version = host["version"] if version is None else int(version)
        if version < 0:
            raise ValueError("version 不能为负")
        delay = self.config["ad_delay_ms"] if delay_ms is None else int(delay_ms)
        self.log_event(
            "host",
            f"注入无偿 ARP 通告：VNI {vni} {ip} -> {mac} (v{version})")
        timer = threading.Timer(
            max(delay, 0) / 1000.0,
            self.net.send_advertisement, (vni, ip, mac, version))
        timer.daemon = True
        self.net.timers.append(timer)
        timer.start()
        return {"vni": vni, "ip": ip, "mac": mac, "version": version,
                "delay_ms": delay}

    def learn(self, vni: int, ip: str, mac: str, version: int,
              source: str) -> None:
        """Leaf processes an inbound advertisement or ARP reply."""
        with self.lock:
            current = self.tables.get(vni, {}).get(ip)
            cur_version = current.version if current else -1
            if version < cur_version:
                self.counters[vni]["stale_discarded"] += 1
                self.log_event(
                    "leaf",
                    f"丢弃迟到的旧{('通告' if source == 'advertisement' else '应答')}："
                    f"VNI {vni} {ip} {mac} (v{version} < v{cur_version})")
                return

            label = "通告" if source == "advertisement" else "广播应答"
            if current and version == cur_version and current.mac == mac:
                self.log_event(
                    "leaf", f"重复{label}已忽略：VNI {vni} {ip} {mac} (v{version})")
                probe = self.probes[vni].get(ip)
                if probe is not None and not probe.done:
                    probe.finish(current)
                    self.probes[vni].pop(ip, None)
                return

            binding = Binding(mac=mac, version=version, source=source,
                              learned_at=time.time())
            self.tables.setdefault(vni, {})[ip] = binding
            self.log_event(
                "leaf",
                f"学习/更新绑定：VNI {vni} {ip} -> {mac} (v{version}，来源 {label})")

            probe = self.probes[vni].get(ip)
            if probe is not None and not probe.done:
                if not probe.broadcast_sent:
                    self.log_event(
                        "leaf",
                        f"广播尚未发出即收到有效{label}，取消广播，直接代答 "
                        f"VNI {vni} {ip}")
                probe.finish(binding)
                self.probes[vni].pop(ip, None)

    # --------------------------------------------------------------- query API
    def _holdoff_fire(self, probe: Probe) -> None:
        """Suppression window elapsed: emit the VNI-wide ARP broadcast."""
        with self.lock:
            # A reset swaps in a fresh probe registry, which retires probes
            # created under the old topology; their pending timers are no-ops.
            if probe.done or self.probes.get(probe.vni, {}).get(probe.ip) is not probe:
                return
            probe.broadcast_sent = True
            probe.holdoff_timer = None
            self.counters[probe.vni]["broadcasts"] += 1
            self.log_event(
                "leaf",
                f"抑制窗口 {probe.holdoff_ms}ms 内无有效通告，向 VNI {probe.vni} "
                f"泛洪 ARP 广播（查询 {probe.ip}，第 "
                f"{self.counters[probe.vni]['broadcasts']} 次）")
        self.net.send_broadcast_reply(probe.vni, probe.ip, probe.version)

    def query(self, vni: int, ip: str, timeout_ms: int | None = None) -> dict:
        """Run one ARP query on a leaf, with an individual deadline."""
        if vni not in VNIS:
            raise ValueError(f"未知 VNI {vni}，演练仅支持 {VNIS}")
        timeout_ms = int(timeout_ms or self.config["query_timeout_ms"])
        if not 0 < timeout_ms <= MAX_QUERY_TIMEOUT_MS:
            raise ValueError(
                f"查询时限需在 1..{MAX_QUERY_TIMEOUT_MS}ms 之间")
        qid = uuid.uuid4().hex[:8]
        started = time.time()
        with self.lock:
            self.counters[vni]["queries"] += 1
            # 1) Table hit: answer straight away, zero broadcast.
            hit = self.tables.get(vni, {}).get(ip)
            if hit is not None:
                elapsed_ms = round((time.time() - started) * 1000, 1)
                self.counters[vni]["proxied"] += 1
                self.log_event(
                    "leaf",
                    f"查询 {qid}：VNI {vni} {ip} 命中本地表，直接代答 {hit.mac}")
                record = {
                    "qid": qid, "vni": vni, "ip": ip, "status": "hit",
                    "mac": hit.mac, "version": hit.version,
                    "elapsed_ms": elapsed_ms, "timeout_ms": timeout_ms,
                    "shared_probe": False,
                }
                self._append_query(record)
                return dict(record)

            # 2) Miss: join the in-flight probe or create one. Single flight
            #    means concurrent queries for the same (VNI, ip) share it and
            #    produce exactly one broadcast at most.
            probe = self.probes[vni].get(ip)
            shared = probe is not None
            if probe is None:
                host = self.hosts[vni].get(ip)
                version = host["version"] if host else 0
                probe = Probe(vni=vni, ip=ip, version=version,
                              holdoff_ms=self.config["holdoff_ms"])
                self.probes[vni][ip] = probe
                probe.holdoff_timer = threading.Timer(
                    probe.holdoff_ms / 1000.0, self._holdoff_fire, (probe,))
                probe.holdoff_timer.daemon = True
                self.log_event(
                    "leaf",
                    f"查询 {qid}：VNI {vni} {ip} 未命中，启动探测"
                    f"（抑制窗口 {probe.holdoff_ms}ms）")
                probe.holdoff_timer.start()
            else:
                self.log_event(
                    "leaf",
                    f"查询 {qid}：VNI {vni} {ip} 复用进行中的探测，不额外广播")
            waiter = probe.subscribe()

        # 3) Wait up to the per-query deadline. A fresh binding installed
        #    while waiting (rebind advertisement included) resolves it with
        #    the new MAC; an expired deadline returns a timeout.
        got = waiter.wait(timeout_ms / 1000.0)
        elapsed_ms = round((time.time() - started) * 1000, 1)
        with self.lock:
            binding = probe.result
            if not got or binding is None:
                self.counters[vni]["timeouts"] += 1
                # Last waiter out cancels a probe still in the hold-off
                # window so an unused broadcast is never counted.
                if not probe.broadcast_sent and not probe.done:
                    probe.finish(None)
                    # The probe may already have been retired by a reset.
                    if self.probes.get(vni, {}).get(ip) is probe:
                        self.probes[vni].pop(ip, None)
                    self.log_event(
                        "leaf",
                        f"查询 {qid}：VNI {vni} {ip} 时限 {timeout_ms}ms 到期，"
                        "广播尚未发出，撤销探测")
                else:
                    self.log_event(
                        "leaf",
                        f"查询 {qid}：VNI {vni} {ip} 时限 {timeout_ms}ms 到期，超时")
                record = {
                    "qid": qid, "vni": vni, "ip": ip, "status": "timeout",
                    "mac": None, "version": None,
                    "elapsed_ms": elapsed_ms, "timeout_ms": timeout_ms,
                    "shared_probe": shared,
                }
            else:
                self.counters[vni]["proxied"] += 1
                self.log_event(
                    "leaf",
                    f"查询 {qid}：VNI {vni} {ip} 代答 {binding.mac} "
                    f"(v{binding.version})，来源 {binding.source}")
                record = {
                    "qid": qid, "vni": vni, "ip": ip, "status": "proxied",
                    "mac": binding.mac, "version": binding.version,
                    "elapsed_ms": elapsed_ms, "timeout_ms": timeout_ms,
                    "shared_probe": shared,
                }
            self._append_query(record)
            return dict(record)

    def _append_query(self, record: dict) -> None:
        self.queries.append(record)
        self._trim_queries()

    def _trim_queries(self) -> None:
        if len(self.queries) > 200:
            del self.queries[:-200]

    def query_many(self, vni: int, ip: str, count: int,
                   timeout_ms: int | None) -> list[dict]:
        """Fire several identical queries concurrently (single-flight test)."""
        count = max(1, min(int(count), 20))
        results: list[dict] = []
        threads = []
        lock = threading.Lock()

        def worker() -> None:
            record = self.query(vni, ip, timeout_ms)
            with lock:
                results.append(record)

        for _ in range(count):
            t = threading.Thread(target=worker, daemon=True)
            threads.append(t)
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        return results

    # ------------------------------------------------------------- inspection
    def snapshot(self) -> dict:
        with self.lock:
            return {
                "vnis": list(VNIS),
                "config": dict(self.config),
                "hosts": {
                    vni: {ip: dict(host) for ip, host in entries.items()}
                    for vni, entries in self.hosts.items()
                },
                "tables": {
                    vni: {
                        ip: {"mac": b.mac, "version": b.version,
                             "source": b.source,
                             "learned_at": b.learned_at}
                        for ip, b in entries.items()
                    }
                    for vni, entries in self.tables.items()
                },
                "counters": {vni: dict(c) for vni, c in self.counters.items()},
                "probes": {
                    vni: {
                        ip: {"version": p.version,
                             "broadcast_sent": p.broadcast_sent,
                             "waiters": len(p.waiters)}
                        for ip, p in entries.items()
                    }
                    for vni, entries in self.probes.items()
                },
                "queries": list(self.queries[-30:]),
                "events": list(self.events[-60:]),
            }


simulator = Simulator()
