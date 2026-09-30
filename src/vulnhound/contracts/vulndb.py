"""漏洞库契约：检测项定义（CheckDef 即 vulndb 行类型，docs/contracts/01 §7）。"""

from typing import Literal

from pydantic import BaseModel

from vulnhound.contracts.results import Severity


class CheckDef(BaseModel):
    """检测项定义：授权清单以 id 引用；detector/verifier 为入口点字符串。"""

    id: str  # 唯一；授权清单引用
    name: str
    severity: Severity
    cwe: str | None = None
    applies_to: list[Literal["url", "form", "upload", "login", "query_param", "form_field"]]
    payloads: list[str]  # 模板可参数化
    detector: str  # 入口点 "detectors.sqli.ErrorBasedDetector"
    verifier: str
    remediation: str
    references: list[str] = []
