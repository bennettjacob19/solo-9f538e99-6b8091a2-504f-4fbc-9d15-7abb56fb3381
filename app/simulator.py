"""VXLAN leaf-switch ARP suppression + ARP audit simulation.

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

ARP 核查（audit）语义（网管怀疑两台主机误用同一 IP 时）:

* 网管在页面选择 VNI、目标 IP 和核查时限发起核查；即使本地绑定表里
  已有该 IP 的绑定，核查也**仍沿模拟链路泛洪一次 ARP 广播**，只收集
  本 VNI 这次广播在核查时限内实际收到的 MAC；
* 样例主机（audit host）使用一个内置地址，但 MAC 与真实主机不同，
  拥有单独配置的回包延迟；可随时接入/断开，**是否回包以广播发出
  那一刻的接入状态为准**（广播发出后再改状态不影响本次回包）；
* 样例主机的应答只服务于核查：只进入核查收集结果，绝不写入叶交换机
  的绑定表，也不会代答普通查询；
* 收到两个不同 MAC -> 判定冲突；时限内只收到一个或没有回包 -> 如实
  展示实收结果（单个 MAC / 无应答）；
* 核查遇到同 VNI 同 IP 一个尚未发出广播的普通探测时，两者**共用
  同一次广播**（抑制窗口结束后那一次）；核查从发起时计时，普通查询
  可能因通告提前代答或超时先结束，但只要核查仍在进行，广播照常发出、
  核查照常跑满自己的时限；
* 单独发起的核查（没有普通查询参与）不写入绑定表。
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

# 样例主机：占用内置地址 10.0.10.42（仅 VNI 10010 部署），MAC 与该 VNI
# 真实主机不同，用于制造“同一 IP 两个 MAC”的冲突现场。它的应答只进入
# ARP 核查的收集结果，绝不写入绑定表。
AUDIT_HOST_VNI = 10010
AUDIT_HOST_IP = "10.0.10.42"
AUDIT_HOST_MAC = "02:00:0a:00:0a:cc"

DEFAULT_QUERY_TIMEOUT_MS = 3000
DEFAULT_AD_DELAY_MS = 120
DEFAULT_REPLY_DELAY_MS = 250
DEFAULT_HOLDOFF_MS = 300
DEFAULT_AUDIT_REPLY_DELAY_MS = 450
DEFAULT_AUDIT_TIMEOUT_MS = 3000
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
class Waiter:
    """One blocking caller (a normal query) waiting on a Probe."""

    event: threading.Event
    kind: str = "query"          # "query" or "audit"
    qid: str = ""
    audit_id: str | None = None
    deadline_ms: int = 0
    started_at: float = 0.0
    result: Binding | None = None
    finished: bool = False


@dataclass
class Probe:
    """One in-flight ARP resolution for a (VNI, ip), shared by all waiters.

    A probe may serve ordinary queries, ARP audits, or both at the same
    time. Audits keep the probe (and its broadcast) alive even after every
    ordinary query has been answered or timed out.
    """

    vni: int
    ip: str
    version: int
    holdoff_ms: int
    audit_only: bool = False
    broadcast_sent: bool = False
    holdoff_timer: threading.Timer | None = None
    waiters: list[Waiter] = field(default_factory=list)
    # Raw MACs harvested from replies to this probe's broadcast, in
    # arrival order. Every audit on the probe reads the same list.
    audit_macs: list[str] = field(default_factory=list)
    # Sample-host reply delay frozen for this probe's broadcast: an audit
    # may override the global setting per call, and concurrent probes must
    # not clobber each other through the shared audit-host config.
    sample_delay_ms: int | None = None
    done: bool = False

    def subscribe(self, waiter: Waiter) -> None:
        self.waiters.append(waiter)

    def active_query_waiters(self) -> list[Waiter]:
        return [w for w in self.waiters
                if w.kind == "query" and not w.finished]

    def active_audits(self) -> list[Waiter]:
        return [w for w in self.waiters
                if w.kind == "audit" and not w.finished]

    def has_audit(self) -> bool:
        return any(w.kind == "audit" for w in self.waiters)

    def wake_all(self) -> None:
        for w in self.waiters:
            w.event.set()

    def finish(self, binding: Binding | None) -> None:
        self.done = True
        if self.holdoff_timer is not None:
            self.holdoff_timer.cancel()
            self.holdoff_timer = None
        for w in self.waiters:
            if not w.finished:
                w.result = binding
            w.event.set()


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

    def send_broadcast_replies(self, probe: Probe) -> None:
        """The ARP broadcast reached the hosts, which now answer.

        Both the real registry host (if any) and the sample audit host
        (only on its built-in VNI/IP) are offered the broadcast. Whether
        each one answers is decided *now*, from the attachment state at
        broadcast emission time; later connect/disconnect does not change
        the already-scheduled reply.
        """
        vni, ip, version = probe.vni, probe.ip, probe.version
        host = self.sim.hosts[vni].get(ip)
        if host is not None:
            delay = self.sim.config["reply_delay_ms"]
            self.sim.log_event(
                "network", f"远端主机 {ip} 生成 ARP 应答 (v{version})，"
                f"约 {delay}ms 后送达叶交换机")
            self._schedule(
                delay,
                self.sim.deliver_reply,
                (probe, "host", host["mac"], version),
            )
        else:
            self.sim.log_event(
                "network", f"VNI {vni} 对 {ip} 的广播：登记主机无人应答")

        sample = self.sim.audit_host
        if (vni == sample["vni"] and ip == sample["ip"]
                and sample["attached_at_broadcast"]):
            # Prefer the per-probe freeze (an audit may have overridden the
            # global delay); fall back to the host's configured delay.
            delay = (probe.sample_delay_ms if probe.sample_delay_ms is not None
                     else sample["reply_delay_ms"])
            self.sim.log_event(
                "network",
                f"样例主机 {ip}（{sample['mac']}）在广播发出时处于接入状态，"
                f"生成核查应答，约 {delay}ms 后送达（只用于核查，不写绑定表）")
            self._schedule(
                delay,
                self.sim.deliver_reply,
                (probe, "audit_host", sample["mac"], version),
            )


class Simulator:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.config = {
            "query_timeout_ms": DEFAULT_QUERY_TIMEOUT_MS,
            "ad_delay_ms": DEFAULT_AD_DELAY_MS,
            "reply_delay_ms": DEFAULT_REPLY_DELAY_MS,
            "holdoff_ms": DEFAULT_HOLDOFF_MS,
            "audit_reply_delay_ms": DEFAULT_AUDIT_REPLY_DELAY_MS,
            "audit_timeout_ms": DEFAULT_AUDIT_TIMEOUT_MS,
        }
        # vni -> ip -> Binding
        self.tables: dict[int, dict[str, Binding]] = {}
        # vni -> ip -> Probe (single-flight registry)
        self.probes: dict[int, dict[str, Probe]] = {v: {} for v in VNIS}
        self.hosts: dict[int, dict[str, dict]] = {}
        self.audit_host: dict = {}
        self.counters: dict[int, dict[str, int]] = {}
        self.events: list[dict] = []
        self.queries: list[dict] = []
        self.audits: list[dict] = []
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
            # Wake any callers still waiting on retired probes; they will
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
            self.audit_host = {
                "vni": AUDIT_HOST_VNI,
                "ip": AUDIT_HOST_IP,
                "mac": AUDIT_HOST_MAC,
                "reply_delay_ms": DEFAULT_AUDIT_REPLY_DELAY_MS,
                "attached": True,
                # Snapshot of `attached` taken when each broadcast fires;
                # the scheduled reply reads this flag rather than live state.
                "attached_at_broadcast": True,
            }
            self.counters = {
                vni: {"broadcasts": 0, "stale_discarded": 0,
                      "queries": 0, "timeouts": 0, "proxied": 0,
                      "audits": 0, "conflicts": 0}
                for vni in VNIS
            }
            self.events.clear()
            self.queries.clear()
            self.audits.clear()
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
            # The sample host's standalone delay follows the global setting
            # unless an audit explicitly overrides it per call.
            if "audit_reply_delay_ms" in updates:
                self.audit_host["reply_delay_ms"] = \
                    updates["audit_reply_delay_ms"]
            return dict(self.config)

    def set_audit_host(self, mac: str | None = None,
                       reply_delay_ms: int | None = None,
                       attached: bool | None = None) -> dict:
        """Configure the sample host: MAC, own reply delay, attachment."""
        with self.lock:
            if mac is not None:
                mac = mac.strip()
                if not valid_mac(mac):
                    raise ValueError(
                        "MAC 地址格式应为 6 个两位十六进制，冒号分隔")
                old = self.audit_host["mac"]
                self.audit_host["mac"] = mac
                self.log_event(
                    "host",
                    f"样例主机 MAC 设置：{old} -> {mac}"
                    f"（VNI {self.audit_host['vni']} {self.audit_host['ip']}）")
            if reply_delay_ms is not None:
                d = int(reply_delay_ms)
                if not 0 <= d <= MAX_QUERY_TIMEOUT_MS:
                    raise ValueError(
                        f"回包延迟需在 0..{MAX_QUERY_TIMEOUT_MS}ms 之间")
                self.audit_host["reply_delay_ms"] = d
                self.log_event(
                    "host", f"样例主机回包延迟单独设置为 {d}ms")
            if attached is not None:
                attached = bool(attached)
                if attached != self.audit_host["attached"]:
                    self.audit_host["attached"] = attached
                    self.log_event(
                        "host",
                        f"样例主机已{'接入' if attached else '断开'}（下次广播发出时"
                        f"{'会' if attached else '不会'}回包；在途广播的回包安排不变）")
            return dict(self.audit_host)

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
              source: str, collect_for_audit: bool = False) -> None:
        """Leaf processes an inbound advertisement or ARP reply.

        ``collect_for_audit`` marks a reply triggered by an audit-only
        broadcast: its MAC is harvested for the audit result but no
        binding-table write happens (a standalone audit never writes).
        """
        with self.lock:
            probe = self.probes.get(vni, {}).get(ip)
            probe_live = probe is not None and not probe.done
            # Audits harvest every on-wire MAC regardless of version, so
            # even a "stale" reply is evidence of who answered the
            # broadcast and must appear in the audit's collected list.
            if (collect_for_audit and probe_live
                    and source == "broadcast_reply"):
                self._collect_audit_mac(probe, mac)

            current = self.tables.get(vni, {}).get(ip)
            cur_version = current.version if current else -1
            if version < cur_version:
                self.counters[vni]["stale_discarded"] += 1
                self.log_event(
                    "leaf",
                    f"丢弃迟到的旧{('通告' if source == 'advertisement' else '应答')}："
                    f"VNI {vni} {ip} {mac} (v{version} < v{cur_version})")
                return

            # Audit-only broadcast: evidence collected above, but the leaf
            # must not install a binding from an audit nobody queried for.
            if collect_for_audit and probe_live and probe.audit_only:
                self.log_event(
                    "leaf",
                    f"核查广播应答 VNI {vni} {ip} -> {mac} (v{version})："
                    "仅计入核查结果，单独核查不写绑定表")
                return

            label = "通告" if source == "advertisement" else "广播应答"
            if current and version == cur_version and current.mac == mac:
                self.log_event(
                    "leaf", f"重复{label}已忽略：VNI {vni} {ip} {mac} (v{version})")
                if probe is not None and not probe.done:
                    # Audits must keep the probe alive until their own
                    # deadline; only ordinary waiters are resolved here.
                    self._resolve_query_waiters(probe, current)
                    if not probe.has_audit():
                        probe.finish(current)
                        self._retire_if_orphaned(probe)
                return

            binding = Binding(mac=mac, version=version, source=source,
                              learned_at=time.time())
            self.tables.setdefault(vni, {})[ip] = binding
            self.log_event(
                "leaf",
                f"学习/更新绑定：VNI {vni} {ip} -> {mac} (v{version}，来源 {label})")

            if probe is not None and not probe.done:
                if not probe.broadcast_sent:
                    self.log_event(
                        "leaf",
                        f"广播尚未发出即收到有效{label}，取消广播，直接代答 "
                        f"VNI {vni} {ip}（如仍有核查在等，其广播不受影响、照常发出）")
                self._resolve_query_waiters(probe, binding)
                if not probe.has_audit():
                    probe.finish(binding)
                    self._retire_if_orphaned(probe)

    def deliver_reply(self, probe: Probe, origin: str,
                      mac: str, version: int) -> None:
        """Delivery callback for a reply scheduled when a broadcast fired.

        ``origin`` distinguishes the real registry host from the sample
        audit host. Sample-host replies feed audits only: they never touch
        the binding table and never answer ordinary queries. Replies that
        find their probe already retired still go through the regular
        learning path, so stale ones are counted and logged rather than
        silently dropped.
        """
        with self.lock:
            if origin == "audit_host":
                # A reset swaps in a fresh probe registry; replies belonging
                # to retired probes are no-ops.
                if probe.done or self.probes.get(probe.vni, {}).get(probe.ip) is not probe:
                    return
                self._collect_audit_mac(probe, mac)
                self.log_event(
                    "leaf",
                    f"收到样例主机核查应答：VNI {probe.vni} {probe.ip} -> {mac}，"
                    "仅计入核查结果，不写绑定表、不代答普通查询")
                return
            live = (not probe.done
                    and self.probes.get(probe.vni, {}).get(probe.ip) is probe)
            # Real host reply: regular version-checked learning path.
            # On an audit-only probe it is harvested as evidence without
            # writing the binding table; on a shared probe it learns
            # normally and may answer the ordinary waiters.
            self.learn(probe.vni, probe.ip, mac, version, "broadcast_reply",
                       collect_for_audit=live)

    def _collect_audit_mac(self, probe: Probe, mac: str) -> None:
        """Append a reply MAC to the probe's audit harvest (dedup, ordered)."""
        if mac not in probe.audit_macs:
            probe.audit_macs.append(mac)
            self.log_event(
                "audit",
                f"核查收集到回包 MAC：VNI {probe.vni} {probe.ip} -> {mac}"
                f"（本广播累计 {len(probe.audit_macs)} 个不同 MAC）")

    def _resolve_query_waiters(self, probe: Probe, binding: Binding) -> None:
        """Answer every still-waiting ordinary query on a probe."""
        for w in probe.waiters:
            if w.kind == "query" and not w.finished:
                w.finished = True
                w.result = binding
                w.event.set()

    def _retire_if_orphaned(self, probe: Probe) -> None:
        """Drop a probe from the registry once nobody is interested in it."""
        if probe.done and not probe.active_audits():
            self.probes.get(probe.vni, {}).pop(probe.ip, None)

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
            # Sample host's reply decision is frozen at emission time.
            if (probe.vni == self.audit_host["vni"]
                    and probe.ip == self.audit_host["ip"]):
                self.audit_host["attached_at_broadcast"] = \
                    self.audit_host["attached"]
            scope = "核查" if probe.audit_only else "查询/核查共用"
            self.log_event(
                "leaf",
                f"抑制窗口 {probe.holdoff_ms}ms 结束，向 VNI {probe.vni} "
                f"泛洪 ARP 广播（{scope}，目标 {probe.ip}，第 "
                f"{self.counters[probe.vni]['broadcasts']} 次）")
        self.net.send_broadcast_replies(probe)

    def _get_or_create_probe(self, vni: int, ip: str,
                             for_audit: bool) -> tuple[Probe, bool]:
        """Join the in-flight probe or create one. Returns (probe, shared)."""
        probe = self.probes[vni].get(ip)
        if probe is not None and not probe.done:
            return probe, True
        host = self.hosts[vni].get(ip)
        version = host["version"] if host else 0
        # Audit-only probes skip the suppression window: an audit always
        # broadcasts, and there is no ordinary query to suppress for.
        holdoff_ms = 0 if for_audit else self.config["holdoff_ms"]
        probe = Probe(vni=vni, ip=ip, version=version,
                      holdoff_ms=holdoff_ms, audit_only=for_audit)
        self.probes[vni][ip] = probe
        if holdoff_ms > 0:
            probe.holdoff_timer = threading.Timer(
                holdoff_ms / 1000.0, self._holdoff_fire, (probe,))
            probe.holdoff_timer.daemon = True
            probe.holdoff_timer.start()
        else:
            # Fire immediately (still via a timer so callers never run
            # network delivery while holding the simulator lock).
            probe.holdoff_timer = threading.Timer(
                0.0, self._holdoff_fire, (probe,))
            probe.holdoff_timer.daemon = True
            probe.holdoff_timer.start()
        return probe, False

    def query(self, vni: int, ip: str, timeout_ms: int | None = None) -> dict:
        """Run one ARP query on a leaf, with an individual deadline."""
        if vni not in VNIS:
            raise ValueError(f"未知 VNI {vni}，演练仅支持 {VNIS}")
        if timeout_ms is None:
            timeout_ms = self.config["query_timeout_ms"]
        timeout_ms = int(timeout_ms)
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
            #    means concurrent queries/audits for the same (VNI, ip)
            #    share it and produce exactly one broadcast at most.
            probe, shared = self._get_or_create_probe(vni, ip, for_audit=False)
            probe.audit_only = False  # a real query now has an interest too
            waiter = Waiter(event=threading.Event(), kind="query", qid=qid,
                            deadline_ms=timeout_ms, started_at=started)
            probe.subscribe(waiter)
            if shared:
                self.log_event(
                    "leaf",
                    f"查询 {qid}：VNI {vni} {ip} 复用进行中的探测，不额外广播")
            else:
                self.log_event(
                    "leaf",
                    f"查询 {qid}：VNI {vni} {ip} 未命中，启动探测"
                    f"（抑制窗口 {probe.holdoff_ms}ms）")

        # 3) Wait up to the per-query deadline. A fresh binding installed
        #    while waiting (rebind advertisement included) resolves it with
        #    the new MAC; an expired deadline returns a timeout.
        got = waiter.event.wait(timeout_ms / 1000.0)
        elapsed_ms = round((time.time() - started) * 1000, 1)
        with self.lock:
            binding = waiter.result
            if not got or binding is None:
                waiter.finished = True
                self.counters[vni]["timeouts"] += 1
                if not probe.broadcast_sent and not probe.has_audit():
                    # Last ordinary waiter out, no audit attached: cancel a
                    # probe still in the hold-off window so an unused
                    # broadcast is never counted.
                    probe.finish(None)
                    self._retire_if_orphaned(probe)
                    self.log_event(
                        "leaf",
                        f"查询 {qid}：VNI {vni} {ip} 时限 {timeout_ms}ms 到期，"
                        "广播尚未发出，撤销探测")
                else:
                    # Broadcast already out (or an audit still needs it):
                    # the query times out but the probe lives on.
                    if probe.has_audit() and not probe.broadcast_sent:
                        self.log_event(
                            "leaf",
                            f"查询 {qid}：VNI {vni} {ip} 时限 {timeout_ms}ms 到期超时；"
                            "核查仍在进行，抑制窗口结束后广播照常发出")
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

    # ----------------------------------------------------------------- audit API
    def audit(self, vni: int, ip: str,
              timeout_ms: int | None = None,
              sample_delay_ms: int | None = None) -> dict:
        """Run one ARP audit: force a broadcast and harvest reply MACs.

        The audit always runs its full deadline from the moment it starts.
        Its result reflects only MACs actually received from *this*
        broadcast within the deadline; nothing here writes the binding
        table.
        """
        if vni not in VNIS:
            raise ValueError(f"未知 VNI {vni}，演练仅支持 {VNIS}")
        if timeout_ms is None:
            timeout_ms = self.config["audit_timeout_ms"]
        timeout_ms = int(timeout_ms)
        if not 0 < timeout_ms <= MAX_QUERY_TIMEOUT_MS:
            raise ValueError(
                f"核查时限需在 1..{MAX_QUERY_TIMEOUT_MS}ms 之间")
        audit_id = "aud-" + uuid.uuid4().hex[:8]
        started = time.time()
        with self.lock:
            self.counters[vni]["audits"] += 1
            if sample_delay_ms is not None:
                d = int(sample_delay_ms)
                if not 0 <= d <= MAX_QUERY_TIMEOUT_MS:
                    raise ValueError(
                        f"样例主机回包延迟需在 0..{MAX_QUERY_TIMEOUT_MS}ms 之间")
                effective_delay = d
            else:
                effective_delay = self.audit_host["reply_delay_ms"]

            table_mac = None
            existing = self.tables.get(vni, {}).get(ip)
            if existing is not None:
                table_mac = existing.mac
            probe, shared = self._get_or_create_probe(vni, ip, for_audit=True)
            # Freeze the sample reply delay onto the probe so the upcoming
            # broadcast uses it regardless of later global config changes;
            # the first audit to join wins, later audits only observe.
            if probe.sample_delay_ms is None:
                probe.sample_delay_ms = effective_delay
            effective_delay = probe.sample_delay_ms
            waiter = Waiter(event=threading.Event(), kind="audit",
                            audit_id=audit_id, deadline_ms=timeout_ms,
                            started_at=started)
            probe.subscribe(waiter)
            if shared:
                self.log_event(
                    "audit",
                    f"核查 {audit_id}：VNI {vni} {ip} 与进行中的普通探测共用一次广播"
                    f"（广播{'已发出' if probe.broadcast_sent else '尚未发出'}），"
                    f"核查时限 {timeout_ms}ms 从发起时起算")
            else:
                self.log_event(
                    "audit",
                    f"核查 {audit_id}：发起 VNI {vni} {ip} ARP 核查，时限 {timeout_ms}ms"
                    f"（即使表内{'已有绑定 ' + table_mac if table_mac else '无绑定'}，"
                    "仍沿模拟链路发广播；核查结果不写绑定表）")

        # Audits always run the full deadline. The event is only used to
        # wake early on a reset; the collected MACs are read at the end.
        waiter.event.wait(timeout_ms / 1000.0)
        elapsed_ms = round((time.time() - started) * 1000, 1)
        with self.lock:
            waiter.finished = True
            macs = list(probe.audit_macs)
            if len(macs) >= 2:
                status = "conflict"
                self.counters[vni]["conflicts"] += 1
                self.log_event(
                    "audit",
                    f"核查 {audit_id}：VNI {vni} {ip} 收到 {len(macs)} 个不同 MAC "
                    f"{macs}，判定 IP 冲突")
            elif len(macs) == 1:
                status = "single"
                self.log_event(
                    "audit",
                    f"核查 {audit_id}：VNI {vni} {ip} 时限内仅收到 1 个 MAC {macs[0]}")
            else:
                status = "no_reply"
                self.log_event(
                    "audit",
                    f"核查 {audit_id}：VNI {vni} {ip} 时限内无回包")
            record = {
                "audit_id": audit_id, "vni": vni, "ip": ip, "status": status,
                "macs": macs, "table_mac_at_start": table_mac,
                "elapsed_ms": elapsed_ms, "timeout_ms": timeout_ms,
                "shared_probe": shared,
                "broadcast_sent": probe.broadcast_sent,
                "sample_reply_delay_ms": effective_delay,
            }
            self.audits.append(record)
            if len(self.audits) > 200:
                del self.audits[:-200]
            # Last audit out retires a probe that no ordinary query uses.
            if not probe.active_audits() and not probe.active_query_waiters():
                probe.finish(None)
                self._retire_if_orphaned(probe)
            return dict(record)

    # ------------------------------------------------------------- inspection
    def snapshot(self) -> dict:
        with self.lock:
            return {
                "vnis": list(VNIS),
                "config": dict(self.config),
                "audit_host": {
                    "vni": self.audit_host["vni"],
                    "ip": self.audit_host["ip"],
                    "mac": self.audit_host["mac"],
                    "reply_delay_ms": self.audit_host["reply_delay_ms"],
                    "attached": self.audit_host["attached"],
                },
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
                             "waiters": len(p.waiters),
                             "audit_macs": list(p.audit_macs),
                             "audit_only": p.audit_only,
                             "has_audit": p.has_audit()}
                        for ip, p in entries.items()
                    }
                    for vni, entries in self.probes.items()
                },
                "queries": list(self.queries[-30:]),
                "audits": list(self.audits[-30:]),
                "events": list(self.events[-60:]),
            }


simulator = Simulator()
