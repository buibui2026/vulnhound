"""A 线引擎对 DVWA 的竖切集成（VH_LAB=1 且 make lab-up）。

M1 验收的 engine 侧前置：真实 AuthGuard 出站 + sensitive-files 检测/验证
全链路（无 LLM、无编排）。DVWA 未登录可达的敏感面 = setup.php（重装页）。
"""

import httpx
import pytest

from vulnhound.auth.guard import AuthGuard
from vulnhound.contracts.authz import AuthorizationRecord, OutboundRequest
from vulnhound.contracts.engine import Entry
from vulnhound.contracts.protocols import EngineCtx
from vulnhound.engine.baseline import fetch_baseline
from vulnhound.store.store import SqliteStore
from vulnhound.vulndb import CheckRegistry

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(__import__("os").environ.get("VH_LAB") != "1",
                       reason="需要 DVWA 靶场（VH_LAB=1）"),
]
DVWA = "http://localhost:8080/"


async def test_sensitive_files_vertical_slice_on_dvwa(tmp_path):
    reg = CheckRegistry.load()
    check = reg.get("sensitive-files")
    async with SqliteStore(tmp_path / "engine-dvwa.db") as store:
        await store.save_authorization(AuthorizationRecord(
            target_pattern="http://localhost:8080/*",
            allowed_check_ids=["sensitive-files"],
            expires_at="2099-01-01T00:00:00", approved_by="test:a-line",
        ))
        guard = AuthGuard(store, httpx.AsyncClient(timeout=10.0))
        entry = Entry(id="itest:e0", url=DVWA, method="GET", entry_type="url")
        baseline = await fetch_baseline(
            entry, guard.send, scan_id="itest")  # 经门卫：trace 先行 + 限速

        ctx = EngineCtx(scan_id="itest", check=check, send=guard.send)
        findings = await reg.make_detector("sensitive-files").detect(entry, baseline, ctx)
        assert findings, "DVWA 未登录面至少应命中 setup.php"

        verdicts = []
        for f in findings:
            verdicts.append(await reg.make_verifier("sensitive-files").verify(f, ctx))
        confirmed = [v for v in verdicts if v.result == "confirmed"]
        assert confirmed, "二次确认应至少 confirm 一条（幂等重放）"

        # 不离线也可以断言：候选与确认都对应真实 trace（不变量 D 由门卫保证）
        timeline = await store.get_trace_timeline("itest")
        assert timeline.http_traces  # A 线出站全部留痕


async def test_detector_outbound_blocked_without_authorization(tmp_path):
    """负向：检测器归因的出站在未授权时必须被门卫拒绝（fail-closed，A 线消费侧验证）。"""
    from vulnhound.contracts.errors import AuthorizationDenied

    async with SqliteStore(tmp_path / "noauthz.db") as store:
        guard = AuthGuard(store, httpx.AsyncClient(timeout=5.0))
        with pytest.raises(AuthorizationDenied):
            await guard.send(OutboundRequest(
                url=DVWA + "setup.php", method="GET",
                check_id="sensitive-files",
                initiator="detector:sensitive-files", scan_id="s2",
            ))
        timeline = await store.get_trace_timeline("s2")
        assert timeline.http_traces == [] or all(
            t.status is None for t in timeline.http_traces
        )  # 拒绝路径只留判定痕迹，不发真实包（status 未回填）
