"""危险文件上传检测器：探测 .php 上传（destructive——授权由门卫按 check_id 强制）。"""

from vulnhound.contracts.engine import BaselineResponse, CandidateFinding, Entry
from vulnhound.contracts.protocols import EngineCtx
from vulnhound.engine.detectors.base import BaseDetector
from vulnhound.engine.httpbuild import derived_canary, entry_type_applies, multipart_request


class FileUploadDetector(BaseDetector):
    """对上传入口 POST multipart 探测文件；上传响应回显文件名即候选。

    探测内容为无害 canary 输出（<?php echo 'canary'; ?>）；
    上传目录的访问验证与残留说明见 verifiers.upload。
    """

    async def detect(
        self, entry: Entry, baseline: BaselineResponse, ctx: EngineCtx
    ) -> list[CandidateFinding]:
        if not entry_type_applies(entry, self.check.applies_to):
            return []
        file_param = next((p for p in entry.params if p.value_type == "file"), None)
        if file_param is None:
            return []
        canary = derived_canary(f"{ctx.scan_id}:{self.check_id}:{entry.id}:upload")
        findings: list[CandidateFinding] = []
        for template in self.check.payloads:
            filename = template.format(canary=canary)
            req = multipart_request(
                ctx, entry, filename=filename,
                content=f"<?php echo '{canary}'; ?>", file_field=file_param.name,
            )
            resp = await self.fire(ctx, req)
            if resp is None:
                continue
            if filename in resp.body_snippet:
                findings.append(self.candidate(
                    ctx, entry, param=file_param.name, payload=filename, request=req,
                    signal=f"上传响应回显 {filename}", confidence="medium", resp=resp,
                ))
                break
        return findings
