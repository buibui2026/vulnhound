"""M3 验收：DVWA 登录态 7/7 检测器 confirmed + destructive 显式授权走查。

前置：make lab-up（含幂等建库）。凭据经 VH_LAB_USER/VH_LAB_PASS（默认
lab/README.md 的 admin/password——env 缺席时仅取靶场公开默认，扫描逻辑零硬编码）。

三层验收：
① engine 层——真实 AuthGuard + 登录会话，7 个检测项全部 confirmed
   （sqli-blind-time 为重放 ≥2 次多数决的容差断言）；
② destructive 负向——file-upload 不在审批白名单：拒绝先于发包（零 trace）；
③ API 层——管线全程（RECON 登录→…→报告）在 cmd-injection 上产出 finding
   （匿名访问 exec 页会被 302 挡回登录页，finding 的存在即会话注入的证明）。
"""

import asyncio
import os

import httpx
import pytest
from asgi_lifespan import LifespanManager

from vulnhound.api.app import create_app
from vulnhound.auth.guard import AuthGuard
from vulnhound.contracts.authz import AuthorizationRecord, Scope
from vulnhound.contracts.engine import BaselineResponse, Entry, Param, Verdict
from vulnhound.contracts.errors import AuthorizationDenied
from vulnhound.contracts.protocols import EngineCtx
from vulnhound.engine.baseline import fetch_baseline
from vulnhound.engine.crawler import CrawlConfig, Crawler
from vulnhound.engine.login import ConfigLoginExecutor, LoginConfig
from vulnhound.store.store import SqliteStore
from vulnhound.vulndb import CheckRegistry

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(os.environ.get("VH_LAB") != "1",
                       reason="需要 DVWA 靶场（VH_LAB=1）"),
]
DVWA = "http://localhost:8080/"
ALL_CHECKS = ["cmd-injection", "sqli-error", "sqli-blind-time", "xss-reflected",
              "file-inclusion", "sensitive-files", "file-upload"]


def _lab_creds() -> LoginConfig:
    return LoginConfig(
        username=os.environ.get("VH_LAB_USER", "admin"),
        password=os.environ.get("VH_LAB_PASS", "password"))


def _applies(check_applies: list[str], entry: Entry) -> bool:
    """与管线同语义的适用判定（entry_type + 参数形态）。"""
    kinds = {entry.entry_type}
    for p in entry.params:
        if p.location == "query":
            kinds.add("query_param")
        elif p.location == "form":
            kinds.add("form_field")
    return bool(set(check_applies) & kinds)


async def test_m3_login_all_seven_confirmed(tmp_path):
    """登录态 DVWA security=low：7/7 检测项 confirmed（spec M3 硬指标）。"""
    reg = CheckRegistry.load()
    assert {c.id for c in reg.checks()} == set(ALL_CHECKS)  # 目录即 7 项，无漂移
    http = httpx.AsyncClient(timeout=30.0)
    async with SqliteStore(tmp_path / "m3.db") as store:
        await store.save_authorization(AuthorizationRecord(
            target_pattern="http://localhost:8080/*",
            scope=Scope(max_rate=25),  # 本机靶场提速（默认 5 rps）
            allowed_check_ids=ALL_CHECKS,
            expires_at="2099-01-01T00:00:00", approved_by="test:m3",
        ))
        guard = AuthGuard(store, http)
        try:
            # —— 登录会话建立（PHPSESSID 注入全程出站）——
            session = await ConfigLoginExecutor(guard).establish(
                DVWA, _lab_creds(), scan_id="m3")
            assert session is not None, "登录失败：make lab-up 是否完成建库？"
            assert "PHPSESSID" in session.cookies

            async def send(req):
                return await guard.send(req, session=session)

            # —— 登录态爬取（避开 logout 会话杀伤链接；login 入口排除，同管线语义）——
            sitemap = await Crawler(send, config=CrawlConfig(
                exclude_paths=("logout",))).crawl(DVWA, scan_id="m3")
            entries = [e for e in sitemap.entries if e.entry_type != "login"]
            assert entries, "登录态爬取应有可测入口"

            confirmed: dict[str, Verdict] = {}
            for check in reg.checks():
                detector = reg.make_detector(check.id)
                verifier = reg.make_verifier(check.id)
                ctx = EngineCtx(scan_id="m3", check=check, send=send, session=session)
                for entry in entries:
                    if not _applies(check.applies_to, entry):
                        continue
                    baseline = await fetch_baseline(entry, send, scan_id="m3")
                    for cand in await detector.detect(entry, baseline, ctx):
                        verdict = await verifier.verify(cand, ctx)
                        if verdict.result == "confirmed":
                            confirmed[check.id] = verdict
                            break
                    if check.id in confirmed:
                        break  # 每检测项一条 confirmed 即满足验收

            missing = set(ALL_CHECKS) - set(confirmed)
            assert not missing, f"登录态 DVWA 未 confirmed 的检测项: {missing}"

            # sqli-blind-time 容差断言：重放多数决（≥2/3），非单次延时
            blind = confirmed["sqli-blind-time"].note
            assert blind.startswith("时间盲注重放"), blind
            assert "多数决" in blind, blind

            # evidence 取证链直连：confirmed 候选的触发请求留有 trace 行
            timeline = await store.get_trace_timeline("m3")
            assert timeline.http_traces
            initiators = {t.initiator for t in timeline.http_traces}
            assert any(i.startswith("detector:") for i in initiators)
            assert any(i.startswith("verifier:") for i in initiators)
        finally:
            await http.aclose()


async def test_m3_destructive_upload_requires_explicit_approval(tmp_path):
    """file-upload 未勾选：CHECK_NOT_ALLOWED 拒绝且零发包（拒绝先于 trace 落库）。"""
    reg = CheckRegistry.load()
    without_upload = [c for c in ALL_CHECKS if c != "file-upload"]
    http = httpx.AsyncClient(timeout=10.0)
    async with SqliteStore(tmp_path / "m3neg.db") as store:
        await store.save_authorization(AuthorizationRecord(
            target_pattern="http://localhost:8080/*",
            allowed_check_ids=without_upload,
            expires_at="2099-01-01T00:00:00", approved_by="test:m3-neg",
        ))
        guard = AuthGuard(store, http)
        try:
            upload_entry = Entry(
                id="neg:e0", url=DVWA + "vulnerabilities/upload/", method="POST",
                params=[
                    Param(name="MAX_FILE_SIZE", location="form", value="100000"),
                    Param(name="uploaded", location="form", value_type="file"),
                    Param(name="Upload", location="form", value="Upload"),
                ],
                entry_type="upload",
            )
            baseline = BaselineResponse(
                status=200, elapsed_ms=1.0, body_digest="0" * 16, body_snippet="")
            ctx = EngineCtx(
                scan_id="neg", check=reg.get("file-upload"), send=guard.send)
            with pytest.raises(AuthorizationDenied) as ei:
                await reg.make_detector("file-upload").detect(
                    upload_entry, baseline, ctx)
            assert ei.value.reason == "check_not_allowed"
            timeline = await store.get_trace_timeline("neg")
            upload_traces = [
                t for t in timeline.http_traces
                if t.initiator.startswith("detector:file-upload")
            ]
            assert upload_traces == []  # 零发包零 trace（fail-closed）
        finally:
            await http.aclose()


async def _wait_state(client, sid, terminal=("completed", "failed"), tries=400):
    st = None
    for _ in range(tries):
        st = (await client.get(f"/scans/{sid}")).json()
        if st["state"] in terminal:
            return st
        await asyncio.sleep(0.25)
    pytest.fail(f"扫描未在时限内结束: {st}")


async def test_m3_api_pipeline_login_vertical(tmp_path, monkeypatch):
    """API 全管线（登录→爬取→检测→验证→triage→报告）：cmd-injection 出 finding。

    匿名访问 exec 页被 302 挡回登录页——finding 的存在即"会话注入全程出站"
    的端到端证明（POST body 消费 + 登录态 + 审批放行三合一）。
    """
    monkeypatch.setenv("VH_LAB_USER", os.environ.get("VH_LAB_USER", "admin"))
    monkeypatch.setenv("VH_LAB_PASS", os.environ.get("VH_LAB_PASS", "password"))
    app = create_app(tmp_path / "m3api.db", http=httpx.AsyncClient(timeout=15.0))
    async with LifespanManager(app) as lm, httpx.AsyncClient(
        transport=httpx.ASGITransport(app=lm.app), base_url="http://test"
    ) as client:
        r = await client.post("/scans", json={
            "targets": [DVWA], "checks": ["cmd-injection"]})
        assert r.status_code == 202
        sid = r.json()["scan_id"]
        await client.post(f"/scans/{sid}/approve", json={
            "approved": True, "approved_check_ids": ["cmd-injection"], "ttl_days": 30})
        st = await _wait_state(client, sid)
        assert st["state"] == "completed", st
        summary = st["findings_summary"]
        assert sum(summary.values()) >= 1, f"cmd-injection 应至少 1 finding: {summary}"

        # 全链 trace：登录 + 爬取 + 基线 + 检测 + 验证（会话内全程留痕）
        tr = (await client.get(f"/scans/{sid}/trace")).json()
        initiators = {t["initiator"] for t in tr["http_traces"]}
        assert "login" in initiators
        assert any(i.startswith("detector:cmd-injection") for i in initiators)
