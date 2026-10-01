"""插件面路由：skills/mcps 安装、挂载（信任确认）、卸载（M4 全路由收口）。"""

from fastapi import APIRouter, Request, UploadFile

from vulnhound.contracts.service_io import MountMcpRequest
from vulnhound.contracts.skills import SkillMeta

router = APIRouter(tags=["plugins"])


# —— /skills ——


@router.get("/skills", response_model=list[SkillMeta])
async def list_skills(request: Request) -> list[SkillMeta]:
    return await request.app.state.plugin_service.list_skills()


@router.post("/skills", status_code=201)
async def install_skill(file: UploadFile, request: Request) -> dict:
    """multipart ZIP 上传安装（spec §4 #8）：解压校验 SKILL.md，失败 422 零残留。"""
    meta = await request.app.state.plugin_service.install_from_zip(await file.read())
    return {"status": "installed", "skill": meta}


@router.delete("/skills/{name}")
async def uninstall_skill(name: str, request: Request) -> dict[str, str]:
    await request.app.state.plugin_service.uninstall_skill(name)
    return {"status": "uninstalled"}


# —— /mcps ——


@router.get("/mcps")
async def list_mcps(request: Request) -> list[dict]:
    return [m.model_dump() for m in await request.app.state.plugin_service.list_mcps()]


@router.post("/mcps", status_code=201)
async def mount_mcp(req: MountMcpRequest, request: Request) -> dict[str, list[str]]:
    tools = await request.app.state.plugin_service.mount_mcp(
        req.name, req.command, trusted=req.trusted)
    return {"tools": tools}


@router.delete("/mcps/{name}")
async def unmount_mcp(name: str, request: Request) -> dict[str, str]:
    await request.app.state.plugin_service.unmount_mcp(name)
    return {"status": "unmounted"}
