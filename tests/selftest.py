"""End-to-end self-tests for the VXLAN ARP-suppression / ARP-audit drill.

Runs in-process against the Flask app (no network needed). If Flask is not
importable it exits with code 2 so the failure reason stays obvious.

Ordinary-query scenarios (legacy behavior, must keep working):
  1. table hit -> instant proxy answer, no broadcast
  2. cold miss -> one broadcast, reply learned and proxied
  3. concurrent identical queries share one broadcast (single flight)
  4. cross-VNI same IP: independent tables/MACs/counters, no leakage
  5. valid advertisement before broadcast -> no broadcast, direct proxy
  6. rebind while queries wait -> new MAC answers; late old reply discarded
  7. late old advertisement after new binding -> discarded
  8. unbound address -> per-query timeout; short timeout suppresses broadcast
  9. input validation (bad VNI / bad MAC / bad timeout)

ARP 核查 scenarios:
  10. standalone audit on a bound address still broadcasts; two distinct
      MACs (real host + sample host) -> conflict; binding table untouched
  11. cross-VNI same address: audit on the other VNI only sees that VNI's
      MAC (sample host does not leak across VNI)
  12. sample host detached at broadcast time -> only the real MAC is seen;
      re-attaching after the broadcast does not resurrect the reply
  13. detached sample host -> zero replies -> no_reply, table still untouched
  14. audit sharing an un-sent normal probe: one broadcast serves both;
      the query is proxied early while the audit keeps running and still
      collects the sample host's second reply arriving after the query ended
  15. audit-only probe on an unbound unknown address -> no_reply and no
      binding-table write
  16. per-audit sample reply delay override
"""

from __future__ import annotations

import os
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from app import app
    from app.simulator import (
        AUDIT_HOST_IP,
        AUDIT_HOST_MAC,
        AUDIT_HOST_VNI,
        simulator,
    )
except ImportError as exc:  # pragma: no cover
    print(f"SKIP: cannot import Flask app ({exc})")
    sys.exit(2)

client = app.test_client()
PASS = 0
FAILURES: list[str] = []

REAL_MAC_10010 = "02:00:0a:00:0a:2a"
REAL_MAC_10020 = "02:00:0a:00:14:2a"


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASS
    if cond:
        PASS += 1
        print(f"  PASS  {name}")
    else:
        FAILURES.append(f"{name} {detail}")
        print(f"  FAIL  {name} {detail}")


def post(path: str, body: dict) -> dict:
    rv = client.post(path, json=body)
    data = rv.get_json()
    assert rv.status_code == 200, f"{path} -> {rv.status_code} {data}"
    return data


def reset() -> dict:
    return post("/api/reset", {})["state"]


def setcfg(**kw) -> None:
    post("/api/config", kw)


def state() -> dict:
    return client.get("/api/state").get_json()["state"]


def counters(vni: int) -> dict:
    return state()["counters"][str(vni)]


def table(vni: int) -> dict:
    return state()["tables"][str(vni)]


def section(title: str) -> None:
    print(f"\n=== {title} ===")


# ---------------------------------------------------------------- scenario 1
section("1. 表命中：直接代答，零广播")
reset()
setcfg(query_timeout_ms=2000, ad_delay_ms=120, reply_delay_ms=250,
       holdoff_ms=300, audit_reply_delay_ms=450, audit_timeout_ms=3000)
r = post("/api/query", {"vni": 10010, "ip": "10.0.10.1"})["results"][0]
check("命中状态为 hit", r["status"] == "hit", str(r))
check("命中返回静态 MAC", r["mac"] == "02:00:0a:00:0a:01", r["mac"])
check("命中耗时 < 20ms", r["elapsed_ms"] < 20, str(r["elapsed_ms"]))
c = counters(10010)
check("命中不产生广播", c["broadcasts"] == 0, str(c))
check("代答计数 +1", c["proxied"] == 1, str(c))

# ---------------------------------------------------------------- scenario 2
section("2. 冷地址未命中：一次广播后学到并代答")
reset()
setcfg(query_timeout_ms=3000, ad_delay_ms=120, reply_delay_ms=250,
       holdoff_ms=300, audit_reply_delay_ms=450, audit_timeout_ms=3000)
t0 = time.time()
r = post("/api/query", {"vni": 10010, "ip": "10.0.10.42"})["results"][0]
wall = (time.time() - t0) * 1000
check("状态为 proxied", r["status"] == "proxied", str(r))
check("学到远端主机 MAC", r["mac"] == REAL_MAC_10010, r["mac"])
check("耗时≈抑制窗口+应答延迟(550ms)±250ms",
      abs(r["elapsed_ms"] - 550) < 250, str(r["elapsed_ms"]))
check("墙钟与记录耗时一致(±250ms)", abs(wall - r["elapsed_ms"]) < 250)
c = counters(10010)
check("VNI 广播恰好 1 次", c["broadcasts"] == 1, str(c))
check("绑定表已写入该 IP", table(10010)["10.0.10.42"]["mac"] == REAL_MAC_10010)
# Second query must now hit the table.
r2 = post("/api/query", {"vni": 10010, "ip": "10.0.10.42"})["results"][0]
check("二次查询表命中", r2["status"] == "hit" and r2["elapsed_ms"] < 20, str(r2))
check("广播次数不增加", counters(10010)["broadcasts"] == 1)

# ---------------------------------------------------------------- scenario 3
section("3. 同 VNI 同 IP 并发查询：合并为一次广播探测")
reset()
setcfg(query_timeout_ms=3000, ad_delay_ms=120, reply_delay_ms=300,
       holdoff_ms=300, audit_reply_delay_ms=450, audit_timeout_ms=3000)
res = post("/api/query",
           {"vni": 10010, "ip": "10.0.10.42", "count": 5})["results"]
check("返回 5 笔结果", len(res) == 5, str(len(res)))
check("全部代答成功", all(x["status"] == "proxied" for x in res))
check("全部返回同一 MAC",
      len({x["mac"] for x in res}) == 1 and res[0]["mac"] == REAL_MAC_10010)
shared = [x for x in res if x["shared_probe"]]
check("除首发外均标记共用探测", len(shared) == 4, str(len(shared)))
c = counters(10010)
check("5 笔并发只产生 1 次广播", c["broadcasts"] == 1, str(c))
check("代答计数为 5", c["proxied"] == 5, str(c))

# ---------------------------------------------------------------- scenario 4
section("4. 跨 VNI 同地址：表与广播互不串扰")
reset()
setcfg(query_timeout_ms=3000, ad_delay_ms=120, reply_delay_ms=200,
       holdoff_ms=300, audit_reply_delay_ms=450, audit_timeout_ms=3000)
r1 = post("/api/query", {"vni": 10010, "ip": "10.0.10.42"})["results"][0]
r2 = post("/api/query", {"vni": 10020, "ip": "10.0.10.42"})["results"][0]
check("VNI10010 答自己的 MAC", r1["mac"] == REAL_MAC_10010, r1["mac"])
check("VNI10020 答自己的 MAC", r2["mac"] == REAL_MAC_10020, r2["mac"])
check("两 VNI 各广播 1 次",
      counters(10010)["broadcasts"] == 1 and counters(10020)["broadcasts"] == 1)
check("两 VNI 表内条目互不可见",
      set(table(10010).keys()) == {"10.0.10.1", "10.0.10.42"}
      and set(table(10020).keys()) == {"10.0.10.1", "10.0.10.42"})
check("同 IP 两条绑定 MAC 不同",
      table(10010)["10.0.10.42"]["mac"] != table(10020)["10.0.10.42"]["mac"])
# Static gateway also overlaps with distinct MACs.
g = post("/api/query", {"vni": 10010, "ip": "10.0.10.1"})["results"][0]
g2 = post("/api/query", {"vni": 10020, "ip": "10.0.10.1"})["results"][0]
check("重叠网关地址也各答各的 MAC",
      g["mac"] == "02:00:0a:00:0a:01" and g2["mac"] == "02:00:0a:00:14:01")
check("网关命中不增加广播",
      counters(10010)["broadcasts"] == 1 and counters(10020)["broadcasts"] == 1)

# ---------------------------------------------------------------- scenario 5
section("5. 广播发出前收到有效通告：零广播直接代答")
reset()
# Hold-off 600ms, advertisement lands at 100ms -> broadcast never goes out.
setcfg(query_timeout_ms=3000, ad_delay_ms=100, reply_delay_ms=300,
       holdoff_ms=600, audit_reply_delay_ms=450, audit_timeout_ms=3000)
t0 = time.time()
ad_out: dict = {}


def run_query5() -> None:
    ad_out["r"] = post(
        "/api/query", {"vni": 10010, "ip": "10.0.10.42"})["results"][0]


th5 = threading.Thread(target=run_query5)
th5.start()
time.sleep(0.05)  # let the probe enter its hold-off window first
ad = post("/api/advertise",
          {"vni": 10010, "ip": "10.0.10.42"})["advertisement"]
check("注入通告携带当前版本 v0", ad["version"] == 0, str(ad))
th5.join()
wall = (time.time() - t0) * 1000
r = ad_out["r"]
check("状态为 proxied", r["status"] == "proxied", str(r))
check("由通告代答（耗时≈150ms 内）", r["elapsed_ms"] < 350, str(r["elapsed_ms"]))
check("墙钟远小于抑制窗口（未等满 600ms）", wall < 350, f"{wall:.0f}ms")
check("广播次数为 0", counters(10010)["broadcasts"] == 0, str(counters(10010)))
b = table(10010)["10.0.10.42"]
check("绑定来源标记为 advertisement", b["source"] == "advertisement", str(b))

# ---------------------------------------------------------------- scenario 6
section("6. 等待期改绑：新 MAC 代答，迟到旧应答被丢弃")
reset()
# Broadcast fires at 300ms; rebind at t=400ms (after broadcast, before the
# old-version reply arrives at t=300+800=1100ms). New ad lands 400+150=550ms.
setcfg(query_timeout_ms=3000, ad_delay_ms=150, reply_delay_ms=800,
       holdoff_ms=300, audit_reply_delay_ms=450, audit_timeout_ms=3000)
query_out: dict = {}


def run_query() -> None:
    query_out["r"] = post(
        "/api/query", {"vni": 10010, "ip": "10.0.10.42"})["results"][0]


th = threading.Thread(target=run_query)
th.start()
time.sleep(0.4)
rb = post("/api/rebind",
          {"vni": 10010, "ip": "10.0.10.42", "mac": "02:00:0a:00:0a:99"})["rebind"]
check("改绑版本号递增到 v1", rb["version"] == 1, str(rb))
th.join()
r = query_out["r"]
check("等待中的查询用新 MAC 代答", r["mac"] == "02:00:0a:00:0a:99", str(r))
check("返回绑定版本为 v1", r["version"] == 1, str(r))
# Let the stale broadcast reply (v0) arrive and the timeline settle.
time.sleep(0.85)
c = counters(10010)
check("旧应答被丢弃计数 >=1", c["stale_discarded"] >= 1, str(c))
check("表内最终为新 MAC v1",
      table(10010)["10.0.10.42"]["mac"] == "02:00:0a:00:0a:99"
      and table(10010)["10.0.10.42"]["version"] == 1)
check("广播只发了 1 次", c["broadcasts"] == 1, str(c))
events = state()["events"]
check("时间线包含丢弃旧应答记录",
      any("丢弃" in e["message"] and "应答" in e["message"] for e in events))

# ---------------------------------------------------------------- scenario 7
section("7. 新绑定生效后迟到的旧通告被丢弃")
reset()
setcfg(query_timeout_ms=3000, ad_delay_ms=120, reply_delay_ms=250,
       holdoff_ms=300, audit_reply_delay_ms=450, audit_timeout_ms=3000)
# Learn v1 quickly via a fast advertisement path: rebind, wait for its ad.
post("/api/rebind",
     {"vni": 10020, "ip": "10.0.10.42", "mac": "02:00:0a:00:14:99"})
time.sleep(0.4)
check("v1 通告已上 leaf 表",
      table(10020)["10.0.10.42"]["version"] == 1
      and table(10020)["10.0.10.42"]["mac"] == "02:00:0a:00:14:99")
before = counters(10020)["stale_discarded"]
# Inject a stale v0 advertisement straight through the learning path.
simulator.learn(10020, "10.0.10.42", "02:00:0a:00:14:2a", 0, "advertisement")
check("旧通告被丢弃，计数 +1",
      counters(10020)["stale_discarded"] == before + 1)
check("表绑定未被旧 MAC 覆盖",
      table(10020)["10.0.10.42"]["mac"] == "02:00:0a:00:14:99")

# ---------------------------------------------------------------- scenario 8
section("8. 未知地址超时：遵守每笔查询时限，短时限抑制广播")
reset()
setcfg(query_timeout_ms=3000, ad_delay_ms=120, reply_delay_ms=250,
       holdoff_ms=400, audit_reply_delay_ms=450, audit_timeout_ms=3000)
t0 = time.time()
r = post("/api/query",
         {"vni": 10010, "ip": "10.0.20.250", "timeout_ms": 200})["results"][0]
wall = (time.time() - t0) * 1000
check("状态为 timeout", r["status"] == "timeout", str(r))
check("约 200ms 返回（±150ms 调度容差）",
      abs(r["elapsed_ms"] - 200) < 150, str(r["elapsed_ms"]))
check("墙钟与时限一致", wall < 400, f"{wall:.0f}ms")
check("时限短于抑制窗口 -> 无广播",
      counters(10010)["broadcasts"] == 0, str(counters(10010)))
check("超时计数 +1", counters(10010)["timeouts"] == 1)
# A longer deadline on the same unbound address does broadcast once.
r2 = post("/api/query",
          {"vni": 10010, "ip": "10.0.20.250", "timeout_ms": 1500})["results"][0]
check("长时限查询同样超时", r2["status"] == "timeout", str(r2))
check("长时限触发了 1 次广播（无人应答）",
      counters(10010)["broadcasts"] == 1, str(counters(10010)))

# ---------------------------------------------------------------- scenario 9
section("9. 输入校验")
reset()
rv = client.post("/api/query", json={"vni": 9999, "ip": "10.0.10.42"})
check("未知 VNI 返回 400", rv.status_code == 400, str(rv.status_code))
rv = client.post("/api/rebind",
                 json={"vni": 10010, "ip": "10.0.10.42", "mac": "not-a-mac"})
check("非法 MAC 返回 400", rv.status_code == 400, str(rv.status_code))
rv = client.post("/api/rebind",
                 json={"vni": 10010, "ip": "10.0.99.99", "mac": "02:00:0a:00:0a:99"})
check("非本 VNI 主机改绑返回 400", rv.status_code == 400, str(rv.status_code))
rv = client.post("/api/query",
                 json={"vni": 10010, "ip": "10.0.10.42", "timeout_ms": 99999})
check("超限查询时限返回 400", rv.status_code == 400, str(rv.status_code))
rv = client.post("/api/config", json={"holdoff_ms": -1})
check("负向配置返回 400", rv.status_code == 400, str(rv.status_code))
rv = client.post("/api/audit",
                 json={"vni": 10010, "ip": "10.0.10.42", "timeout_ms": 0})
check("核查时限越界返回 400", rv.status_code == 400, str(rv.status_code))
rv = client.post("/api/audit-host", json={"mac": "bad-mac"})
check("样例主机非法 MAC 返回 400", rv.status_code == 400, str(rv.status_code))

# --------------------------------------------------------------- scenario 10
section("10. 单独核查已绑定地址：仍发广播，两个不同 MAC 报冲突且不写表")
reset()
setcfg(query_timeout_ms=3000, ad_delay_ms=120, reply_delay_ms=200,
       holdoff_ms=300, audit_reply_delay_ms=400, audit_timeout_ms=2000)
# First learn the real host into the binding table.
q = post("/api/query", {"vni": AUDIT_HOST_VNI, "ip": AUDIT_HOST_IP})["results"][0]
check("前置查询学到真实主机 MAC", q["mac"] == REAL_MAC_10010, str(q))
before_bc = counters(AUDIT_HOST_VNI)["broadcasts"]
table_before = dict(table(AUDIT_HOST_VNI)[AUDIT_HOST_IP])
a = post("/api/audit",
         {"vni": AUDIT_HOST_VNI, "ip": AUDIT_HOST_IP,
          "timeout_ms": 1500})["audit"]
check("核查判定为 conflict", a["status"] == "conflict", str(a))
check("实收两个不同 MAC",
      set(a["macs"]) == {REAL_MAC_10010, AUDIT_HOST_MAC}, str(a["macs"]))
check("核查跑满自己的时限（≈1500ms ±250ms）",
      abs(a["elapsed_ms"] - 1500) < 250, str(a["elapsed_ms"]))
check("核查单独发起 -> 未共用普通探测", a["shared_probe"] is False, str(a))
check("即使表内已有绑定仍额外发了 1 次广播",
      counters(AUDIT_HOST_VNI)["broadcasts"] == before_bc + 1,
      str(counters(AUDIT_HOST_VNI)))
after_entry = table(AUDIT_HOST_VNI)[AUDIT_HOST_IP]
check("核查不写绑定表（MAC/版本/来源均不变）",
      after_entry["mac"] == table_before["mac"]
      and after_entry["version"] == table_before["version"]
      and after_entry["source"] == table_before["source"],
      f"{after_entry} vs {table_before}")
check("冲突计数 +1", counters(AUDIT_HOST_VNI)["conflicts"] == 1)
check("核查结果记录了发起时表内 MAC",
      a["table_mac_at_start"] == REAL_MAC_10010, str(a))

# --------------------------------------------------------------- scenario 11
section("11. 跨 VNI 同地址核查：只见本 VNI 的 MAC，样例主机不跨 VNI")
reset()
setcfg(query_timeout_ms=3000, ad_delay_ms=120, reply_delay_ms=200,
       holdoff_ms=300, audit_reply_delay_ms=400, audit_timeout_ms=2000)
a10 = post("/api/audit",
           {"vni": 10010, "ip": "10.0.10.42", "timeout_ms": 1500})["audit"]
a20 = post("/api/audit",
           {"vni": 10020, "ip": "10.0.10.42", "timeout_ms": 1500})["audit"]
check("VNI10010 核查见到真实主机与样例主机两个 MAC",
      a10["status"] == "conflict"
      and set(a10["macs"]) == {REAL_MAC_10010, AUDIT_HOST_MAC}, str(a10))
check("VNI10020 核查只见本 VNI 真实 MAC（single）",
      a20["status"] == "single" and a20["macs"] == [REAL_MAC_10020], str(a20))
check("样例主机 MAC 未泄漏到 VNI10020",
      AUDIT_HOST_MAC not in a20["macs"], str(a20["macs"]))
check("两 VNI 各发 1 次核查广播",
      counters(10010)["broadcasts"] == 1 and counters(10020)["broadcasts"] == 1)
# Every audit here was standalone: the real-host replies must not have
# installed any bindings either.
check("单独核查后两 VNI 绑定表均无该地址（不写表）",
      "10.0.10.42" not in table(10010) and "10.0.10.42" not in table(10020),
      f"{table(10010)} / {table(10020)}")

# --------------------------------------------------------------- scenario 12
section("12. 广播发出时断开样例主机：只收真实 MAC，之后再接也不补回")
reset()
setcfg(query_timeout_ms=3000, ad_delay_ms=120, reply_delay_ms=200,
       holdoff_ms=300, audit_reply_delay_ms=400, audit_timeout_ms=2000)
post("/api/audit-host", {"attached": False})
a = post("/api/audit",
         {"vni": AUDIT_HOST_VNI, "ip": AUDIT_HOST_IP,
          "timeout_ms": 1200})["audit"]
check("样例主机断开 -> 仅收到真实主机 1 个 MAC",
      a["status"] == "single" and a["macs"] == [REAL_MAC_10010], str(a))
check("断开时核查不产生冲突计数",
      counters(AUDIT_HOST_VNI)["conflicts"] == 0)
# Re-attach while no broadcast is pending: next audit must see both again.
post("/api/audit-host", {"attached": True})
a2 = post("/api/audit",
          {"vni": AUDIT_HOST_VNI, "ip": AUDIT_HOST_IP,
           "timeout_ms": 1200})["audit"]
check("重新接入后下次核查恢复两个 MAC 冲突",
      a2["status"] == "conflict"
      and set(a2["macs"]) == {REAL_MAC_10010, AUDIT_HOST_MAC}, str(a2))

# --------------------------------------------------------------- scenario 13
section("13. 无任何主机应答的核查：no_reply，且不写绑定表")
reset()
setcfg(query_timeout_ms=3000, ad_delay_ms=120, reply_delay_ms=200,
       holdoff_ms=300, audit_reply_delay_ms=400, audit_timeout_ms=2000)
# Unknown address -> no registry host, and the sample host only answers its
# own built-in VNI/IP, so nobody replies to this broadcast.
a = post("/api/audit",
         {"vni": 10020, "ip": "10.0.99.250", "timeout_ms": 800})["audit"]
check("无主机应答 -> no_reply", a["status"] == "no_reply" and a["macs"] == [],
      str(a))
check("核查仍发出了广播", counters(10020)["broadcasts"] == 1)
check("无回包核查不写绑定表", "10.0.99.250" not in table(10020))
# And with the sample host detached, its built-in address audit only sees
# the real host's single MAC (already covered in scenario 12); here verify
# detaching it never produces a phantom MAC on the other VNI either.
post("/api/audit-host", {"attached": False})
a2 = post("/api/audit",
          {"vni": 10020, "ip": "10.0.10.42", "timeout_ms": 800})["audit"]
check("VNI10020 核查不受样例主机接入状态影响（始终只见本 VNI MAC）",
      a2["status"] == "single" and a2["macs"] == [REAL_MAC_10020], str(a2))
check("该核查同样不写绑定表", "10.0.10.42" not in table(10020))

# --------------------------------------------------------------- scenario 14
section("14. 核查与尚未发广播的普通探测共用一次广播；第二份应答晚于查询结束")
reset()
# Hold-off 500ms: broadcast at t=500ms. Real reply at 500+200=700ms ends the
# query. Sample reply at 500+1200=1700ms -- well after the query finished,
# but inside the 2500ms audit window.
setcfg(query_timeout_ms=3000, ad_delay_ms=120, reply_delay_ms=200,
       holdoff_ms=500, audit_reply_delay_ms=1200, audit_timeout_ms=2500)
query_out: dict = {}
audit_out: dict = {}


def run_query14() -> None:
    query_out["r"] = post(
        "/api/query",
        {"vni": AUDIT_HOST_VNI, "ip": AUDIT_HOST_IP,
         "timeout_ms": 2000})["results"][0]


def run_audit14() -> None:
    time.sleep(0.1)  # audit joins after the ordinary probe exists
    audit_out["a"] = post(
        "/api/audit",
        {"vni": AUDIT_HOST_VNI, "ip": AUDIT_HOST_IP,
         "timeout_ms": 2500})["audit"]


tq = threading.Thread(target=run_query14)
ta = threading.Thread(target=run_audit14)
tq.start()
ta.start()
tq.join()
ta.join()
q14, a14 = query_out["r"], audit_out["a"]
check("普通查询被真实主机应答（proxied）",
      q14["status"] == "proxied" and q14["mac"] == REAL_MAC_10010, str(q14))
check("查询在样例应答之前就结束（耗时 < 1200ms）",
      q14["elapsed_ms"] < 1200, str(q14["elapsed_ms"]))
check("核查标记为共用普通探测的广播", a14["shared_probe"] is True, str(a14))
check("核查仍跑满 2500ms 时限",
      abs(a14["elapsed_ms"] - 2500) < 300, str(a14["elapsed_ms"]))
check("核查收齐两个 MAC（含晚到的样例主机应答）-> 冲突",
      a14["status"] == "conflict"
      and set(a14["macs"]) == {REAL_MAC_10010, AUDIT_HOST_MAC}, str(a14))
check("整个流程只发了 1 次广播（共用）",
      counters(AUDIT_HOST_VNI)["broadcasts"] == 1,
      str(counters(AUDIT_HOST_VNI)))
check("样例主机 MAC 未进入绑定表",
      table(AUDIT_HOST_VNI)[AUDIT_HOST_IP]["mac"] == REAL_MAC_10010)
check("冲突计数 +1", counters(AUDIT_HOST_VNI)["conflicts"] == 1)

# --------------------------------------------------------------- scenario 15
section("15. 单独核查未知地址：no_reply 且不写绑定表")
reset()
setcfg(query_timeout_ms=3000, ad_delay_ms=120, reply_delay_ms=200,
       holdoff_ms=300, audit_reply_delay_ms=400, audit_timeout_ms=2000)
a = post("/api/audit",
         {"vni": 10010, "ip": "10.0.30.77", "timeout_ms": 700})["audit"]
check("未知地址核查 no_reply", a["status"] == "no_reply" and a["macs"] == [],
      str(a))
check("核查立即发广播（无抑制窗口）",
      counters(10010)["broadcasts"] == 1, str(counters(10010)))
check("发起时表内无该地址", a["table_mac_at_start"] is None, str(a))
check("核查结束后绑定表仍无该地址", "10.0.30.77" not in table(10010))
check("核查不增加代答/超时计数",
      counters(10010)["proxied"] == 0 and counters(10010)["timeouts"] == 0)

# --------------------------------------------------------------- scenario 16
section("16. 核查级样例主机回包延迟覆盖与接入快照")
reset()
# Global sample delay 3000ms exceeds the audit window, so the sample host
# can only answer within 1200ms if the per-audit override (200ms) really
# reaches the broadcast scheduling path.
setcfg(query_timeout_ms=3000, ad_delay_ms=120, reply_delay_ms=150,
       holdoff_ms=300, audit_reply_delay_ms=3000, audit_timeout_ms=2000)
a = post("/api/audit",
         {"vni": AUDIT_HOST_VNI, "ip": AUDIT_HOST_IP, "timeout_ms": 1200,
          "sample_delay_ms": 200})["audit"]
check("核查记录采用了本次覆盖延迟 200ms",
      a["sample_reply_delay_ms"] == 200, str(a))
check("覆盖延迟下样例应答在时限内到达 -> 收到两个 MAC",
      a["status"] == "conflict" and len(a["macs"]) == 2, str(a))
# Without the override the global 3000ms delay misses the window.
a2 = post("/api/audit",
          {"vni": AUDIT_HOST_VNI, "ip": AUDIT_HOST_IP,
           "timeout_ms": 800})["audit"]
check("无覆盖时全局 3000ms 延迟让样例应答错过 800ms 窗口 -> 只见真实 MAC",
      a2["status"] == "single" and a2["macs"] == [REAL_MAC_10010], str(a2))
check("全局样例延迟配置未被覆盖调用污染（仍 3000ms）",
      state()["config"]["audit_reply_delay_ms"] == 3000
      and state()["audit_host"]["reply_delay_ms"] == 3000)
# Snapshot semantics: detach AFTER the broadcast has been emitted. Reset
# timing so broadcast fires quickly, then detach mid-flight.
setcfg(holdoff_ms=0, reply_delay_ms=200, audit_reply_delay_ms=800)
post("/api/audit-host", {"attached": True})
a3_out: dict = {}


def run_audit16() -> None:
    a3_out["a"] = post(
        "/api/audit",
        {"vni": AUDIT_HOST_VNI, "ip": AUDIT_HOST_IP,
         "timeout_ms": 1500})["audit"]


t = threading.Thread(target=run_audit16)
t.start()
time.sleep(0.15)  # broadcast (hold-off 0) already emitted; sample reply pending
post("/api/audit-host", {"attached": False})
t.join()
a3 = a3_out["a"]
check("广播后断开不影响已安排的样例回包，仍判冲突",
      a3["status"] == "conflict"
      and AUDIT_HOST_MAC in a3["macs"], str(a3))

# --------------------------------------------------------------------- summary
print("\n" + "=" * 60)
if FAILURES:
    print(f"FAILED: {len(FAILURES)} 项失败，{PASS} 项通过")
    for f in FAILURES:
        print("  -", f)
    sys.exit(1)
print(f"ALL PASSED: {PASS} 项断言全部通过")
sys.exit(0)
