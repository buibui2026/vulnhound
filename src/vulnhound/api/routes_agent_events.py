"""agent-events 路由：GET /scans/{id}/agent-events —— 结构化 agent 执行流（spec §4 #7）。

agent_traces 只存哈希摘要；本端点消费 agent_events 表的决策/工具调用参数与
结果/输出 JSON 明细（M6 §6 数据模型）。?role= 按角色过滤。
"""

from fastapi import APIRouter, Request

from vulnhound.contracts.protocols import Store
from vulnhound.contracts.rows import AgentEventRow

router = APIRouter(prefix="/scans", tags=["agent-events"])


@router.get("/{scan_id}/agent-events", response_model=list[AgentEventRow])
async def get_agent_events(
    scan_id: str, request: Request, role: str | None = None
) -> list[AgentEventRow]:
    store: Store = request.app.state.runtime.store
    await store.get_scan(scan_id)  # 不存在 → ScanNotFound → 404
    return await store.get_agent_events(scan_id, role=role)
