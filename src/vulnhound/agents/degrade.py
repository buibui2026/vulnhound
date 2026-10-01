"""四角色降级策略（05-agents.md 降级硬规则：LLM 不可用/超预算不阻塞扫描）。"""

from typing import Any

from pydantic import BaseModel


def degrade_output(role: str, task: BaseModel | None) -> Any:
    """按角色构造降级输出；attack 的降级是"不启用"（返回 None）。"""
    if task is None:
        return None
    data = task.model_dump(mode="json")
    if role == "triage":
        from vulnhound.contracts.agent_io import TriageOutput
        return TriageOutput(finding_id=data["finding"]["id"],
                            verdict="needs_review", reason="LLM 降级")
    if role == "report":
        from vulnhound.contracts.agent_io import ReportOutput
        return ReportOutput(sections=[])
    if role == "recon":
        from vulnhound.contracts.agent_io import ReconOutput
        return ReconOutput(decisions=[], login_plan=None)
    return None  # attack：不启用，调用方回退 CheckDef.payloads
