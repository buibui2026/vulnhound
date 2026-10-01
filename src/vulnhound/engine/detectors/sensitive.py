"""敏感文件检测器：字典 GET + （状态码 + 内容指纹）双判定。"""

import re

from vulnhound.contracts.engine import BaselineResponse, CandidateFinding, Entry
from vulnhound.contracts.protocols import EngineCtx
from vulnhound.engine.detectors.base import BaseDetector
from vulnhound.engine.httpbuild import build_request, origin_of

# 字典路径 → 内容指纹（验证器复用；无指纹的路径不判定，宁缺毋滥）。
# 键统一小写：fingerprint_of 对入参 lower 后做子串匹配。
PATH_FINGERPRINTS: list[tuple[str, re.Pattern[str]]] = [
    (".git/head", re.compile(r"ref:\s*refs/")),
    (".git/config", re.compile(r"\[core\]|\[remote\s")),
    (".env", re.compile(r"^[A-Z_][A-Z0-9_]*=", re.MULTILINE)),
    ("phpinfo", re.compile(r"phpinfo\s*\(|PHP Version", re.IGNORECASE)),
    ("setup.php", re.compile(r"create\s*/?\s*reset\s*database|database setup", re.IGNORECASE)),
    ("server-status", re.compile(r"Apache (Server )?Status", re.IGNORECASE)),
    (".sql", re.compile(r"CREATE TABLE|INSERT INTO", re.IGNORECASE)),
]


def fingerprint_of(path_or_url: str) -> tuple[str, re.Pattern[str]] | None:
    """字典路径（或以字典路径结尾的 URL）→ 指纹。"""
    p = path_or_url.lower()
    for key, fp in PATH_FINGERPRINTS:
        if key in p:
            return key, fp
    return None


class SensitiveFilesDetector(BaseDetector):
    """对入口 origin 逐字典路径 GET：status=200 且指纹命中才候选（不注入参数）。"""

    async def detect(
        self, entry: Entry, baseline: BaselineResponse, ctx: EngineCtx
    ) -> list[CandidateFinding]:
        base = origin_of(entry.url).rstrip("/")
        findings: list[CandidateFinding] = []
        for path in self.check.payloads:
            fp = fingerprint_of(path)
            if fp is None:
                continue
            req = build_request(ctx, entry, url=f"{base}/{path}")
            resp = await self.fire(ctx, req)
            if resp is None:
                continue
            if resp.status == 200 and fp[1].search(resp.body_snippet):
                findings.append(self.candidate(
                    ctx, entry, param=None, payload=path, request=req,
                    signal=f"200 + {path} 指纹命中（{fp[0]}）", confidence="high", resp=resp,
                ))
        return findings
