"""六接缝共享契约测试基类（docs/contracts/02「共享契约测试」小节）。

用法（M1+ 实现方）：在自己的 ``test_*.py`` 中继承对应基类并实现
``make_sut()``，即得全套契约用例——M0 骨架阶段用例体统一为
``pytest.skip("实现未注册")``，实现方逐个替换为真实断言。

本文件不以 ``test_`` 开头，pytest 不收集；基类的 ``make_sut`` 为抽象
方法，未实现即不可实例化。§7 状态机矩阵已由 test_state_machine.py 覆盖。
"""

from abc import ABC, abstractmethod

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
    """§5 存储接缝契约（tests/contracts/test_store.py 继承）。"""

    @abstractmethod
    def make_sut(self) -> Store: ...

    def test_transition_atomic(self):
        """transition_scan 内部同事务写 scan_events（不变量 B，迁移原子性）。"""
        pytest.skip("实现未注册")

    def test_http_trace_first(self):
        """trace 先行：发包前 http_trace 已落库并可取回 trace_id（时间线顺序可断言）。"""
        pytest.skip("实现未注册")

    def test_query_views_correct(self):
        """视图正确：get_trace_timeline / get_finding_chain 与落库行一致。"""
        pytest.skip("实现未注册")


class GateKeeperContractTest(ABC):
    """§6 出站门卫接缝契约（tests/contracts/test_gatekeeper.py 继承）。"""

    @abstractmethod
    def make_sut(self) -> GateKeeper: ...

    def test_unauthorized_zero_packets(self):
        """未授权零发包：allowed=False 时绝不发包。"""
        pytest.skip("实现未注册")

    def test_send_order_fixed(self):
        """顺序断言：查清单 → 校验检测项 → 限速 → 先落 http_trace → 发包。"""
        pytest.skip("实现未注册")

    def test_ci_mode_rejects_without_interaction(self):
        """CI 模式不交互直接拒（fail-closed）。"""
        pytest.skip("实现未注册")
