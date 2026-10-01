"""AuthService：授权清单管理用例（list/create/revoke）。"""

from vulnhound.contracts.authz import AuthorizationRecord
from vulnhound.contracts.protocols import Store


class AuthService:
    def __init__(self, store: Store):
        self._store = store

    async def list_(self) -> list[AuthorizationRecord]:
        return await self._store.list_authorizations()

    async def create(self, rec: AuthorizationRecord) -> None:
        await self._store.save_authorization(rec)

    async def save_and_replace(self, rec: AuthorizationRecord) -> None:
        """替换式保存：同 pattern 的旧授权全部撤销，只留这一条（防累积）。"""
        await self._store.revoke_authorization(rec.target_pattern)
        await self._store.save_authorization(rec)

    async def revoke(self, target_pattern: str) -> None:
        await self._store.revoke_authorization(target_pattern)
