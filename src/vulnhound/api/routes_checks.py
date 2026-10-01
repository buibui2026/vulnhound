"""检测项目录路由（spec §4 #5）：GET /checks 从 CheckRegistry 读漏洞库目录。"""

from fastapi import APIRouter, Request
from pydantic import BaseModel

from vulnhound.contracts.results import Severity
from vulnhound.contracts.vulndb import CheckDef

router = APIRouter(prefix="/checks", tags=["checks"])


class CheckView(BaseModel):
    """面板漏洞库条目：destructive=目标侧写入型（授权须显式勾选本检测项）。"""

    id: str
    name: str
    severity: Severity
    applies_to: list[str]
    destructive: bool
    enabled: bool  # 恒 True：启停持久化属 store 扩展（spec §4 #5），本端点先供目录


def _destructive(check: CheckDef) -> bool:
    """数据驱动推导：applies_to 含 upload 即目标侧写入型检测。

    唯一命中者为 file-upload（docs/modules/04-engine.md 的 destructive 标
    即此检测）——上传探针会在目标侧落文件，授权清单必须显式批准。
    """
    return "upload" in check.applies_to


@router.get("", response_model=list[CheckView])
async def list_checks(request: Request) -> list[CheckView]:
    registry = request.app.state.runtime.registry
    return [
        CheckView(id=c.id, name=c.name, severity=c.severity,
                  applies_to=list(c.applies_to), destructive=_destructive(c),
                  enabled=True)
        for c in registry.checks()
    ]
