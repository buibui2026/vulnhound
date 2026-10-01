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

    async def revoke(self, target_pattern: str) -> None:
        await self._store.revoke_authorization(target_pattern)
