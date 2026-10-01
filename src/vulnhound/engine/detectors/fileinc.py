"""文件包含/路径穿越检测器：注入路径读已知系统文件，按内容特征判定。"""

import re

from vulnhound.contracts.engine import BaselineResponse, CandidateFinding, Entry
from vulnhound.contracts.protocols import EngineCtx
from vulnhound.engine.detectors.base import BaseDetector
from vulnhound.engine.httpbuild import inject_for_entry, injectable_params

# 已知文件的内容特征（验证器复用）
FILE_FINGERPRINTS: dict[str, re.Pattern[str]] = {
    "passwd": re.compile(r"root:[x*]?:0:0:[^:]*:[^:]*:"),
    "hosts": re.compile(r"127\.0\.0\.1\s+localhost|::1\s+localhost"),
    "boot.ini": re.compile(r"\[boot loader\]", re.IGNORECASE),
    "win.ini": re.compile(r"\[fonts\]|\[extensions\]", re.IGNORECASE),
}


def fingerprints_for(payload: str) -> list[tuple[str, re.Pattern[str]]]:
    """payload 提到的文件 → 对应内容特征；未收录文件不参与判定。"""
    p = payload.lower()
    return [(key, fp) for key, fp in FILE_FINGERPRINTS.items() if key in p]


def match_fingerprint(body: str, fps: list[tuple[str, re.Pattern[str]]]) -> str | None:
    for key, fp in fps:
        if fp.search(body):
            return key
    return None


class FileInclusionDetector(BaseDetector):
    """穿越/协议路径注入：响应命中对应文件特征且基线不含该特征才候选（防页面自含）。"""

    async def detect(
        self, entry: Entry, baseline: BaselineResponse, ctx: EngineCtx
    ) -> list[CandidateFinding]:
        findings: list[CandidateFinding] = []
        for param in injectable_params(entry, self.check.applies_to):
            for payload in self.check.payloads:
                fps = fingerprints_for(payload)
                if not fps:
                    continue
                req = inject_for_entry(ctx, entry, param, payload)
                resp = await self.fire(ctx, req)
                if resp is None:
                    continue
                hit = match_fingerprint(resp.body_snippet, fps)
                if hit and not match_fingerprint(baseline.body_snippet, fps):
                    findings.append(self.candidate(
                        ctx, entry, param=param.name, payload=payload, request=req,
                        signal=f"{hit} 内容特征命中（穿越读取）", confidence="high", resp=resp,
                    ))
                    break
        return findings
