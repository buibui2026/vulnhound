"""授权清单匹配器：fail-closed 判定顺序为契约（docs/contracts/02 §6）。

顺序：CI 且无命中 → CI_MODE；pattern 无命中 → UNAUTHORIZED；
过期 → EXPIRED；检测项不在白名单 → CHECK_NOT_ALLOWED；全过 → 放行并返回记录。
"""

from datetime import UTC, datetime
from fnmatch import fnmatchcase

from pydantic import BaseModel

from vulnhound.contracts.authz import AuthorizationRecord, DenyReason


class MatchResult(BaseModel):
    """匹配结论：allowed=False 时 deny 必有值。"""

    allowed: bool
    record: AuthorizationRecord | None = None
    deny: DenyReason | None = None


class AuthorizationMatcher:
    """纯函数语义：同输入同输出，无状态。"""

    def match(
        self,
        records: list[AuthorizationRecord],
        url: str,
        *,
        check_id: str | None,
        now: datetime,
        ci: bool,
    ) -> MatchResult:
        hits = [r for r in records if fnmatchcase(url, r.target_pattern)]
        if not hits:
            return MatchResult(
                allowed=False,
                deny=DenyReason.CI_MODE if ci else DenyReason.UNAUTHORIZED,
            )
        # 取最晚过期者（多条命中时最宽容判定仍受过期与白名单约束）
        rec = max(hits, key=lambda r: _aware(r.expires_at))  # type: ignore[arg-type]
        if _aware(rec.expires_at) <= _aware(now):
            return MatchResult(allowed=False, deny=DenyReason.EXPIRED)
        if not self._check_allowed(rec.allowed_check_ids, check_id):
            return MatchResult(allowed=False, deny=DenyReason.CHECK_NOT_ALLOWED)
        return MatchResult(allowed=True, record=rec)

    @staticmethod
    def _check_allowed(
        allowed: list[str] | str, check_id: str | None
    ) -> bool:
        if allowed == "all":
            return True
        # 白名单限定时无 check_id 的请求按 fail-closed 拒绝（如探测请求挂错清单）
        if check_id is None:
            return False
        return check_id in allowed


def _aware(dt: datetime | str) -> datetime:
    """归一为 aware datetime：str 先解析（model_copy 可绕过校验），naive 视为 UTC。"""
    if isinstance(dt, str):
        dt = datetime.fromisoformat(dt)
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
