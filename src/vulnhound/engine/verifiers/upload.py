"""危险文件上传验证器：上传后访问探测文件，执行回显 canary 才 confirmed。"""

from vulnhound.contracts.authz import OutboundRequest
from vulnhound.contracts.engine import CandidateFinding, Verdict
from vulnhound.contracts.protocols import EngineCtx
from vulnhound.engine.httpbuild import derived_canary, origin_of
from vulnhound.engine.verifiers.base import BaseVerifier


class FileUploadVerifier(BaseVerifier):
    """GET 常见上传目录下的探测文件；响应包含 canary 输出即 confirmed。

    低影响说明：探测文件内容为无害 echo canary；目标侧无删除接口时
    探测文件会残留（note 中注明，M3 汇合后接清理能力则补）。
    """

    UPLOAD_DIRS = ("hackable/uploads/", "uploads/", "upfiles/", "files/")

    async def verify(self, candidate: CandidateFinding, ctx: EngineCtx) -> Verdict:
        req = candidate.trigger_request
        if req is None:
            return self.verdict(candidate, "inconclusive", note="候选缺少触发请求上下文")
        # 与检测器同种子派生——canary/文件名无需跨阶段传递即可复算（确定性红利）
        canary = derived_canary(f"{ctx.scan_id}:{self.check_id}:{candidate.entry_id}:upload")
        filename = f"vh_probe_{canary}.php"
        origin = origin_of(req.url).rstrip("/")
        outbound_failed = True
        for directory in self.UPLOAD_DIRS:
            probe = OutboundRequest(
                url=f"{origin}/{directory}{filename}", method="GET",
                check_id=ctx.check.id, initiator=f"verifier:{self.check_id}",
                scan_id=ctx.scan_id,
            )
            resp = await self.replay(ctx, probe)
            if resp is None:
                continue
            outbound_failed = False
            if resp.status == 200 and canary in resp.body_snippet:
                return self.verdict(
                    candidate, "confirmed",
                    note=f"{directory}{filename} 可执行回显 canary"
                         f"（探测文件未清理：目标无删除接口）",
                )
        if outbound_failed:
            return self.verdict(candidate, "inconclusive", note="验证出站全部失败")
        return self.verdict(candidate, "refuted", note="常见上传目录均未发现探测文件")
