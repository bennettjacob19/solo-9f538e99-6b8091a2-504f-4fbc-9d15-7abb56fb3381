"""Flask front-end for the VXLAN ARP-suppression drill."""

from __future__ import annotations

from flask import Flask, jsonify, render_template, request

from .simulator import VNIS, simulator

app = Flask(__name__)


class ApiError(Exception):
    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


@app.errorhandler(ApiError)
def handle_api_error(err: ApiError):
    return jsonify({"ok": False, "error": str(err)}), err.status


@app.errorhandler(ValueError)
def handle_value_error(err: ValueError):
    return jsonify({"ok": False, "error": str(err)}), 400


def _vni() -> int:
    try:
        vni = int(request.json.get("vni"))
    except (AttributeError, TypeError, ValueError):
        raise ApiError("vni 必须是整数")
    if vni not in VNIS:
        raise ApiError(f"未知 VNI {vni}，演练仅支持 {VNIS}")
    return vni


@app.get("/")
def index():
    return render_template("index.html", vnis=VNIS)


@app.get("/api/state")
def get_state():
    return jsonify({"ok": True, "state": simulator.snapshot()})


@app.post("/api/config")
def update_config():
    payload = request.get_json(silent=True) or {}
    allowed = ("query_timeout_ms", "ad_delay_ms", "reply_delay_ms", "holdoff_ms")
    updates = {}
    for key in allowed:
        if key in payload and payload[key] != "":
            try:
                updates[key] = int(payload[key])
            except (TypeError, ValueError):
                raise ApiError(f"{key} 必须是整数毫秒")
    if not updates:
        raise ApiError("没有可更新的配置项")
    return jsonify({"ok": True, "config": simulator.set_config(**updates)})


@app.post("/api/rebind")
def rebind():
    payload = request.get_json(silent=True) or {}
    vni = _vni()
    ip = (payload.get("ip") or "").strip()
    new_mac = (payload.get("mac") or "").strip()
    if not ip:
        raise ApiError("ip 不能为空")
    result = simulator.rebind(vni, ip, new_mac)
    return jsonify({"ok": True, "rebind": result})


@app.post("/api/advertise")
def advertise():
    payload = request.get_json(silent=True) or {}
    vni = _vni()
    ip = (payload.get("ip") or "").strip()
    if not ip:
        raise ApiError("ip 不能为空")
    mac = (payload.get("mac") or "").strip() or None
    version = payload.get("version")
    version = int(version) if version not in (None, "") else None
    delay_ms = payload.get("delay_ms")
    delay_ms = int(delay_ms) if delay_ms not in (None, "") else None
    result = simulator.inject_advertisement(vni, ip, mac, version, delay_ms)
    return jsonify({"ok": True, "advertisement": result})


@app.post("/api/query")
def query():
    payload = request.get_json(silent=True) or {}
    vni = _vni()
    ip = (payload.get("ip") or "").strip()
    if not ip:
        raise ApiError("ip 不能为空")
    timeout = payload.get("timeout_ms") or None
    count = int(payload.get("count") or 1)
    if count < 1:
        raise ApiError("并发数至少为 1")
    if count == 1:
        return jsonify({"ok": True, "results": [simulator.query(vni, ip, timeout)]})
    return jsonify({"ok": True,
                    "results": simulator.query_many(vni, ip, count, timeout)})


@app.post("/api/reset")
def reset():
    simulator.reset()
    return jsonify({"ok": True, "state": simulator.snapshot()})
