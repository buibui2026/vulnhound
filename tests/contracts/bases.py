"""六接缝共享契约测试基类（docs/contracts/02「共享契约测试」小节）。

用法（M1+ 实现方）：在自己的 ``test_*.py`` 中继承对应基类并实现
``make_sut()``，即得全套契约用例——M0 骨架阶段用例体统一为
``pytest.skip("实现未注册")``，实现方逐个替换为真实断言。

本文件不以 ``test_`` 开头，pytest 不收集；基类的 ``make_sut`` 为抽象
方法，未实现即不可实例化。§7 状态机矩阵已由 test_state_machine.py 覆盖。
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass

import pytest

from vulnhound.contracts.protocols import (
    Detector,
    GateKeeper,
    LLMClient,
    Store,
    Tool,
    Verifier,
)


class DetectorContractTest(ABC):
    """§1 检测器接缝契约（tests/contracts/test_detector.py 继承）。"""

    @abstractmethod
    def make_sut(self) -> Detector: ...

    def test_same_input_same_output(self):
        """同输入两次调用结果一致（可复现、纯函数语义）。"""
        pytest.skip("实现未注册")

    def test_candidate_carries_evidence_and_matching_check_id(self):
        """候选必带 evidence_id；check_id 与 self.check_id 一致。"""
        pytest.skip("实现未注册")

    def test_outbound_error_no_finding_no_raise(self):
        """ctx.send 抛 OutboundError 时不产生 finding、不抛出（编排层熔断）。"""
        pytest.skip("实现未注册")


class VerifierContractTest(ABC):
    """§2 验证器接缝契约（tests/contracts/test_verifier.py 继承）。"""

    @abstractmethod
    def make_sut(self) -> Verifier: ...

    def test_time_based_majority_by_replay(self):
        """时间型判定必须重放 ≥2 次多数决（抗抖动）。"""
        pytest.skip("实现未注册")

    def test_low_impact(self):
        """低影响断言：无害 canary、最小延时、能清理则清理。"""
        pytest.skip("实现未注册")


class ToolContractTest(ABC):
    """§3 工具接缝契约（tests/contracts/test_tool.py 继承）。"""

    @abstractmethod
    def make_sut(self) -> Tool: ...

    def test_schema_validation_first(self):
        """参数先过 JSON Schema 校验，失败立即返回 ToolError(code="schema")。"""
        pytest.skip("实现未注册")

    def test_permission_routing(self):
        """权限路由：safe 直行；network 经 GateKeeper；destructive 需白名单显式授权。"""
        pytest.skip("实现未注册")

    def test_never_raises(self):
        """执行失败以 ToolResult 返回，不向调用方抛异常。"""
        pytest.skip("实现未注册")


class LLMClientContractTest(ABC):
    """§4 LLM 接缝契约（tests/contracts/test_llm.py 继承）。"""

    @abstractmethod
    def make_sut(self) -> LLMClient: ...

    def test_retries_then_raises_llm_unavailable(self):
        """网络/5xx 指数退避重试 2 次后抛 LLMUnavailable（agents 走降级路径）。"""
        pytest.skip("实现未注册")

    def test_usage_backfilled(self):
        """usage 必须回填（预算熔断与 agent_traces 依赖它）。"""
        pytest.skip("实现未注册")


class StoreContractTest(ABC):
    """§5 存储接缝契约（tests/store/test_store.py 继承）。"""

    @abstractmethod
    async def make_sut(self) -> Store: ...
    # 返回已就绪（已打开）的 Store；close_sut 负责释放（含连接线程）。

    @abstractmethod
    async def close_sut(self, sut: Store) -> None: ...

    async def test_transition_atomic(self):
        """transition_scan 内部同事务写 scan_events（不变量 B，迁移原子性）。"""
        from vulnhound.contracts.errors import IllegalTransition
        from vulnhound.contracts.state import ScanEvent, ScanState

        sut = await self.make_sut()
        try:
            row = await sut.create_scan("http://t/", requested_checks=["c1"])
            out = await sut.transition_scan(row.id, ScanEvent.SUBMIT, trigger="contract")
            assert out.state is ScanState.AWAITING_APPROVAL
            tv = await sut.get_trace_timeline(row.id)
            assert len(tv.events) == 1 and tv.events[0].to_state is ScanState.AWAITING_APPROVAL
            with pytest.raises(IllegalTransition):  # 非法组合拒绝
                await sut.transition_scan(row.id, ScanEvent.COMPLETE, trigger="contract")
            tv2 = await sut.get_trace_timeline(row.id)
            assert len(tv2.events) == 1  # 回滚零残留
            assert (await sut.get_scan(row.id)).state is ScanState.AWAITING_APPROVAL
        finally:
            await self.close_sut(sut)

    async def test_http_trace_first(self):
        """trace 先行：append 即得 trace_id（status 未回填），发包后回填结果。"""
        from datetime import UTC, datetime

        from vulnhound.contracts.rows import HttpTraceRow

        sut = await self.make_sut()
        try:
            row = await sut.create_scan("http://t/", requested_checks=[])
            tid = await sut.append_http_trace(HttpTraceRow(
                id="", scan_id=row.id, method="GET", url="http://t/a",
                status=None, latency_ms=None, initiator="probe",
                finding_id=None, ts=datetime.now(UTC),
            ))
            assert tid, "append 必须返回 trace_id"
            tv = await sut.get_trace_timeline(row.id)
            assert [t.id for t in tv.http_traces] == [tid]
            assert tv.http_traces[0].status is None  # 先落库：此刻还没有响应
            await sut.update_http_trace(tid, status=200, latency_ms=1.5)
            tv2 = await sut.get_trace_timeline(row.id)
            assert tv2.http_traces[0].status == 200
            assert tv2.http_traces[0].latency_ms == 1.5
        finally:
            await self.close_sut(sut)

    async def test_query_views_correct(self):
        """视图正确：get_trace_timeline / get_finding_chain 与落库行一致。"""
        from datetime import UTC, datetime

        from vulnhound.contracts.results import Evidence, Finding
        from vulnhound.contracts.rows import HttpTraceRow

        sut = await self.make_sut()
        try:
            row = await sut.create_scan("http://t/", requested_checks=[])
            await sut.append_http_trace(HttpTraceRow(
                id="tr1", scan_id=row.id, method="GET", url="http://t/f1",
                status=200, latency_ms=2.0, initiator="detector:c1",
                finding_id="f1", ts=datetime.now(UTC),
            ))
            await sut.upsert_finding(Finding(
                id="f1", scan_id=row.id, check_id="c1", entry_id="http://t/f1",
                severity="high", cwe="CWE-79", status="confirmed",
                triage_reason="r",
            ))
            await sut.save_evidence("f1", Evidence(
                id="", request_snippet="req", response_snippet="resp",
                poc_steps=["s1"], http_trace_ids=["tr1"],
            ))
            findings = await sut.get_findings(row.id)
            assert [f.id for f in findings] == ["f1"]
            chain = await sut.get_finding_chain("f1")
            assert chain.finding.id == "f1"
            assert [e.poc_steps for e in chain.evidence] == [["s1"]]
            assert [t.id for t in chain.http_traces] == ["tr1"]  # 证据链锚点可取回
            tv = await sut.get_trace_timeline(row.id)
            assert [t.id for t in tv.http_traces] == ["tr1"]
        finally:
            await self.close_sut(sut)

    async def test_plugin_registration_roundtrip(self):
        """插件注册持久化（M4）：save 落库、list 按 kind 过滤、remove 摘除。"""
        from vulnhound.contracts.rows import PluginRegistration

        sut = await self.make_sut()
        try:
            reg = PluginRegistration(
                kind="mcp", name="contract-echo",
                spec={"command": ["python", "echo.py"]}, trusted=True,
            )
            await sut.save_plugin_registration(reg)
            hits = [r for r in await sut.list_plugin_registrations("mcp")
                    if r.name == "contract-echo"]
            assert len(hits) == 1 and hits[0].trusted and hits[0].spec["command"]
            skills = await sut.list_plugin_registrations("skill")  # kind 隔离
            assert not any(r.name == "contract-echo" for r in skills)
            up = reg.model_copy(update={"trusted": False})  # 同名重存 = 覆盖
            await sut.save_plugin_registration(up)
            hits2 = [r for r in await sut.list_plugin_registrations("mcp")
                     if r.name == "contract-echo"]
            assert len(hits2) == 1 and hits2[0].trusted is False
            await sut.remove_plugin_registration("mcp", "contract-echo")
            assert not any(r.name == "contract-echo"
                           for r in await sut.list_plugin_registrations("mcp"))
        finally:
            await self.close_sut(sut)

    async def test_agent_events_roundtrip(self):
        """agent 执行流事件（M6 §6）：append 落库、get 按 role 过滤 + seq 升序。"""
        sut = await self.make_sut()
        try:
            row = await sut.create_scan("http://t/", requested_checks=[])
            await sut.append_agent_event(row.id, "recon", 1, "task_start",
                                         {"task_json": {"scan_id": row.id}})
            await sut.append_agent_event(row.id, "recon", 2, "llm_call",
                                         {"turn": 1, "decision": "text"})
            await sut.append_agent_event(row.id, "triage", 1, "task_start",
                                         {"task_json": {}})
            events = await sut.get_agent_events(row.id)
            assert [(e.role, e.seq) for e in events] == [
                ("recon", 1), ("recon", 2), ("triage", 1)]
            recon = await sut.get_agent_events(row.id, role="recon")
            assert [e.seq for e in recon] == [1, 2]
            assert recon[0].event_type == "task_start"
            assert recon[0].payload == {"task_json": {"scan_id": row.id}}
        finally:
            await self.close_sut(sut)


@dataclass
class GateHarness:
    """门卫契约测试脚手架：gate + 真实 store + 包/顺序记录器。

    events 记录跨层顺序（"trace" = append_http_trace，"packet" = 实际出站），
    使"先落 trace 后发包"可在共享套件里做严格顺序断言。
    """

    gate: GateKeeper
    store: Store
    packets: list[str]
    events: list[str]

    async def grant(
        self, pattern: str = "http://t/*", checks: object = "all"
    ) -> None:
        from datetime import UTC, datetime, timedelta

        from vulnhound.contracts.authz import AuthorizationRecord

        await self.store.save_authorization(AuthorizationRecord(
            target_pattern=pattern, allowed_check_ids=checks,  # type: ignore[arg-type]
            expires_at=datetime.now(UTC) + timedelta(days=30), approved_by="contract",
        ))


class GateKeeperContractTest(ABC):
    """§6 出站门卫接缝契约（tests/auth/test_guard.py 继承）。"""

    @abstractmethod
    async def make_harness(self, *, ci: bool = False) -> GateHarness: ...

    @abstractmethod
    async def close_harness(self, h: GateHarness) -> None: ...

    async def test_unauthorized_zero_packets(self):
        """未授权零发包：allowed=False 时绝不发包。"""
        from vulnhound.contracts.authz import OutboundRequest
        from vulnhound.contracts.errors import AuthorizationDenied

        h = await self.make_harness()
        try:
            with pytest.raises(AuthorizationDenied):
                await h.gate.send(OutboundRequest(
                    url="http://unauthorized/x", method="GET", initiator="probe"))
            assert h.packets == []
            assert h.events == []  # 零 trace：拒绝路径不落任何痕迹
        finally:
            await self.close_harness(h)

    async def test_send_order_fixed(self):
        """顺序断言：查清单 → 校验检测项 → 限速 → 先落 http_trace → 发包。"""
        from vulnhound.contracts.authz import OutboundRequest

        h = await self.make_harness()
        try:
            await h.grant()
            resp = await h.gate.send(OutboundRequest(
                url="http://t/a", method="GET", initiator="probe", scan_id="s0"))
            assert resp.status == 200
            assert h.events == ["trace", "packet"]  # 不变量 D：先落 trace 再发包
            tv = await h.store.get_trace_timeline("s0")
            assert tv.http_traces and tv.http_traces[0].status == 200  # 回填
        finally:
            await self.close_harness(h)

    async def test_ci_mode_rejects_without_interaction(self):
        """CI 模式不交互直接拒（fail-closed）。"""
        from vulnhound.contracts.authz import OutboundRequest
        from vulnhound.contracts.errors import AuthorizationDenied

        h = await self.make_harness(ci=True)
        try:
            with pytest.raises(AuthorizationDenied) as ei:
                await h.gate.send(OutboundRequest(
                    url="http://t/a", method="GET", initiator="probe"))
            assert ei.value.reason == "ci_mode"
            assert h.packets == []
        finally:
            await self.close_harness(h)
