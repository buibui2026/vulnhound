"""契约测试用例的通用实现（继承 tests/contracts/bases.py 骨架）。

M0 骨架阶段的 pytest.skip 体由 A 线实现方在此替换为真实断言；
具体检测器/验证器测试类（Test* 前缀）继承本模块的 Cases 类并只提供装配钩子。
本文件不以 test_ 开头，pytest 不收集。
"""

from __future__ import annotations

import re

from tests.contracts.bases import DetectorContractTest, VerifierContractTest
from tests.engine.helpers import ScriptedSend
from vulnhound.contracts.engine import BaselineResponse, CandidateFinding, Entry
from vulnhound.contracts.errors import OutboundError
from vulnhound.contracts.protocols import EngineCtx
from vulnhound.vulndb import CheckRegistry

REG = CheckRegistry.load()
DESTRUCTIVE = re.compile(r"rm\s+-rf|shutdown|drop\s+table|truncate|wget\s|curl\s|mkfs", re.IGNORECASE)


def ctx_for(check_id: str, send) -> EngineCtx:
    return EngineCtx(scan_id="s1", check=REG.get(check_id), send=send)


def ctx_boom(check_id: str) -> EngineCtx:
    async def boom(_req):
        raise OutboundError("network down")

    return EngineCtx(scan_id="s1", check=REG.get(check_id), send=boom)


class DetectorCases(DetectorContractTest):
    """§1 检测器契约的通用实现；子类提供 make_sut + make_hit。"""

    def make_hit(self) -> tuple[Entry, BaselineResponse, EngineCtx]:
        """装配一次正向命中的 (entry, baseline, ctx)；两次独立装配结果必须一致。"""
        raise NotImplementedError

    def test_same_input_same_output(self):
        import asyncio

        sut = self.make_sut()
        e1, b1, c1 = self.make_hit()
        e2, b2, c2 = self.make_hit()
        r1 = asyncio.run(sut.detect(e1, b1, c1))
        r2 = asyncio.run(sut.detect(e2, b2, c2))
        assert r1, "正向装配必须产生候选"
        assert r1 == r2, "同输入两次调用结果必须一致（纯函数语义）"

    def test_candidate_carries_evidence_and_matching_check_id(self):
        import asyncio

        sut = self.make_sut()
        entry, baseline, c = self.make_hit()
        for f in asyncio.run(sut.detect(entry, baseline, c)):
            assert f.check_id == sut.check_id
            assert f.evidence_id, "候选必带证据引用"
            assert f.entry_id == entry.id

    def test_outbound_error_no_finding_no_raise(self):
        import asyncio

        sut = self.make_sut()
        entry, baseline, _ = self.make_hit()
        out = asyncio.run(sut.detect(entry, baseline, ctx_boom(sut.check_id)))
        assert out == [], "出站失败：不产生 finding 也不抛出（编排层熔断）"


class VerifierCases(VerifierContractTest):
    """§2 验证器契约的通用实现；子类提供 make_sut + make_candidate + make_confirm_send。"""

    def make_candidate(self) -> CandidateFinding:
        raise NotImplementedError

    def make_confirm_send(self) -> ScriptedSend:
        """scripted send：使 verify() 得以 confirmed（或至少完成重放流程）。"""
        raise NotImplementedError

    def _run(self):
        import asyncio

        sut = self.make_sut()
        send = self.make_confirm_send()
        verdict = asyncio.run(sut.verify(self.make_candidate(), ctx_for(sut.check_id, send)))
        return sut, send, verdict

    def test_time_based_majority_by_replay(self):
        """通用语义：confirmed 必须有新出站取证——不许凭候选数据直接确认。"""
        _, send, verdict = self._run()
        if verdict.result == "confirmed":
            assert send.requests, "confirmed 缺少重放开站（无新证据即确认=违约）"

    def test_low_impact(self):
        sut, send, _ = self._run()
        for r in send.requests:
            blob = r.url + (r.body or "")
            assert not DESTRUCTIVE.search(blob), f"{sut.check_id} 出站含破坏性模式: {blob[:80]}"
