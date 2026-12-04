"""End-to-end self-tests for the VXLAN ARP-suppression drill.

Runs in-process against the Flask app (no network needed). If Flask is not
importable it exits with code 2 so the failure reason stays obvious.

Scenarios:
  1. table hit -> instant proxy answer, no broadcast
  2. cold miss -> one broadcast, reply learned and proxied
  3. concurrent identical queries share one broadcast (single flight)
  4. cross-VNI same IP: independent tables/MACs/counters, no leakage
  5. valid advertisement before broadcast -> no broadcast, direct proxy
  6. rebind while queries wait -> new MAC answers; late old reply discarded
  7. late old advertisement after new binding -> discarded
  8. unbound address -> per-query timeout; short timeout suppresses broadcast
  9. input validation (bad VNI / bad MAC / bad timeout)
"""

from __future__ import annotations

import os
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from app import app
    from app.simulator import simulator
except ImportError as exc:  # pragma: no cover
    print(f"SKIP: cannot import Flask app ({exc})")
    sys.exit(2)

client = app.test_client()
PASS = 0
FAILURES: list[str] = []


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


def counters(vni: int) -> dict:
    return client.get("/api/state").get_json()["state"]["counters"][str(vni)]


def table(vni: int) -> dict:
    return client.get("/api/state").get_json()["state"]["tables"][str(vni)]


def section(title: str) -> None:
    print(f"\n=== {title} ===")


# ---------------------------------------------------------------- scenario 1
section("1. 表命中：直接代答，零广播")
reset()
setcfg(query_timeout_ms=2000, ad_delay_ms=120, reply_delay_ms=250, holdoff_ms=300)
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
setcfg(query_timeout_ms=3000, ad_delay_ms=120, reply_delay_ms=250, holdoff_ms=300)
t0 = time.time()
r = post("/api/query", {"vni": 10010, "ip": "10.0.10.42"})["results"][0]
wall = (time.time() - t0) * 1000
check("状态为 proxied", r["status"] == "proxied", str(r))
check("学到远端主机 MAC", r["mac"] == "02:00:0a:00:0a:2a", r["mac"])
check("耗时≈抑制窗口+应答延迟(550ms)±250ms",
      abs(r["elapsed_ms"] - 550) < 250, str(r["elapsed_ms"]))
check("墙钟与记录耗时一致(±250ms)", abs(wall - r["elapsed_ms"]) < 250)
c = counters(10010)
check("VNI 广播恰好 1 次", c["broadcasts"] == 1, str(c))
check("绑定表已写入该 IP", table(10010)["10.0.10.42"]["mac"] == "02:00:0a:00:0a:2a")
# Second query must now hit the table.
r2 = post("/api/query", {"vni": 10010, "ip": "10.0.10.42"})["results"][0]
check("二次查询表命中", r2["status"] == "hit" and r2["elapsed_ms"] < 20, str(r2))
check("广播次数不增加", counters(10010)["broadcasts"] == 1)

# ---------------------------------------------------------------- scenario 3
section("3. 同 VNI 同 IP 并发查询：合并为一次广播探测")
reset()
setcfg(query_timeout_ms=3000, ad_delay_ms=120, reply_delay_ms=300, holdoff_ms=300)
res = post("/api/query",
           {"vni": 10010, "ip": "10.0.10.42", "count": 5})["results"]
check("返回 5 笔结果", len(res) == 5, str(len(res)))
check("全部代答成功", all(x["status"] == "proxied" for x in res))
check("全部返回同一 MAC",
      len({x["mac"] for x in res}) == 1 and res[0]["mac"] == "02:00:0a:00:0a:2a")
shared = [x for x in res if x["shared_probe"]]
check("除首发外均标记共用探测", len(shared) == 4, str(len(shared)))
c = counters(10010)
check("5 笔并发只产生 1 次广播", c["broadcasts"] == 1, str(c))
check("代答计数为 5", c["proxied"] == 5, str(c))

# ---------------------------------------------------------------- scenario 4
section("4. 跨 VNI 同地址：表与广播互不串扰")
reset()
setcfg(query_timeout_ms=3000, ad_delay_ms=120, reply_delay_ms=200, holdoff_ms=300)
r1 = post("/api/query", {"vni": 10010, "ip": "10.0.10.42"})["results"][0]
r2 = post("/api/query", {"vni": 10020, "ip": "10.0.10.42"})["results"][0]
check("VNI10010 答自己的 MAC", r1["mac"] == "02:00:0a:00:0a:2a", r1["mac"])
check("VNI10020 答自己的 MAC", r2["mac"] == "02:00:0a:00:14:2a", r2["mac"])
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
setcfg(query_timeout_ms=3000, ad_delay_ms=100, reply_delay_ms=300, holdoff_ms=600)
t0 = time.time()
ad_out: dict = {}


def run_query5() -> None:
    ad_out["r"] = post(
        "/api/query", {"vni": 10010, "ip": "10.0.10.42"})["results"][0]


import threading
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
setcfg(query_timeout_ms=3000, ad_delay_ms=150, reply_delay_ms=800, holdoff_ms=300)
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
events = client.get("/api/state").get_json()["state"]["events"]
check("时间线包含丢弃旧应答记录",
      any("丢弃" in e["message"] and "应答" in e["message"] for e in events))

# ---------------------------------------------------------------- scenario 7
section("7. 新绑定生效后迟到的旧通告被丢弃")
reset()
setcfg(query_timeout_ms=3000, ad_delay_ms=120, reply_delay_ms=250, holdoff_ms=300)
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
setcfg(query_timeout_ms=3000, ad_delay_ms=120, reply_delay_ms=250, holdoff_ms=400)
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

# --------------------------------------------------------------------- summary
print("\n" + "=" * 60)
if FAILURES:
    print(f"FAILED: {len(FAILURES)} 项失败，{PASS} 项通过")
    for f in FAILURES:
        print("  -", f)
    sys.exit(1)
print(f"ALL PASSED: {PASS} 项断言全部通过")
sys.exit(0)
