"""POST /skills multipart ZIP 上传契约（spec §4 #8）：合法安装 / 非法拒装（零残留）。

请求格式为 multipart/form-data（字段 file: ZIP 文件）；服务端解压 tmpdir →
递归找 SKILL.md → 校验 frontmatter → 拷入 skills 目录。任一环节失败 → 422
（PluginError，含原因），且 skills 目录零残留。
"""

import io
import zipfile

import httpx
import pytest
from asgi_lifespan import LifespanManager

from vulnhound.api.app import create_app

SKILL_MD = "---\nname: fp-patterns\ndescription: 误报模式库\n---\n\n# 全文"


def _handler(request):
    return httpx.Response(200, text="<html>dvwa</html>")


@pytest.fixture
async def client(tmp_path):
    app = create_app(tmp_path / "t.db", http=httpx.AsyncClient(
        transport=httpx.MockTransport(_handler), timeout=10.0),
        skills_dir=tmp_path / "skills")
    async with LifespanManager(app) as lm:
        transport = httpx.ASGITransport(app=lm.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
            yield c


def _zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for path, content in files.items():
            zf.writestr(path, content)
    return buf.getvalue()


async def _upload(client, data: bytes):
    return await client.post(
        "/skills", files={"file": ("skill.zip", data, "application/zip")})


async def test_valid_zip_installs_lists_deletes(client, tmp_path):
    data = _zip({"fp-patterns/SKILL.md": SKILL_MD,
                 "fp-patterns/references/patterns.md": "# 模式清单"})
    r = await _upload(client, data)
    assert r.status_code == 201, r.text
    assert r.json() == {"status": "installed",
                        "skill": {"name": "fp-patterns", "description": "误报模式库"}}

    installed = tmp_path / "skills" / "fp-patterns"  # 落地即持久（文件系统为准）
    assert (installed / "SKILL.md").is_file()
    assert (installed / "references" / "patterns.md").is_file()

    lst = await client.get("/skills")
    assert any(m["name"] == "fp-patterns" for m in lst.json())

    d = await client.delete("/skills/fp-patterns")
    assert d.status_code == 200
    lst2 = await client.get("/skills")
    assert not any(m["name"] == "fp-patterns" for m in lst2.json())


async def test_zip_missing_frontmatter_maps_422_zero_residue(client, tmp_path):
    data = _zip({"fp-patterns/SKILL.md": "# 没有 frontmatter 的正文"})
    r = await _upload(client, data)
    assert r.status_code == 422 and r.json()["error"] == "PluginError"
    assert "frontmatter" in r.json()["detail"]
    assert not (tmp_path / "skills" / "fp-patterns").exists()  # 零残留


async def test_empty_zip_maps_422(client):
    r = await _upload(client, _zip({"readme.txt": "只有说明没有技能"}))
    assert r.status_code == 422 and r.json()["error"] == "PluginError"
    assert "SKILL.md" in r.json()["detail"]


async def test_not_a_zip_maps_422(client):
    r = await _upload(client, b"this is definitely not a zip file")
    assert r.status_code == 422 and r.json()["error"] == "PluginError"
    assert "ZIP" in r.json()["detail"]


async def test_multi_skill_zip_rejected(client, tmp_path):
    data = _zip({"a/SKILL.md": SKILL_MD,
                 "b/SKILL.md": "---\nname: b\ndescription: 第二个\n---\n"})
    r = await _upload(client, data)
    assert r.status_code == 422 and r.json()["error"] == "PluginError"
    assert "一个" in r.json()["detail"]
    assert not any(p.name in {"a", "b"} for p in (tmp_path / "skills").glob("*")
                   if (tmp_path / "skills").exists())  # 拒绝即零残留


async def test_zip_slip_entry_rejected(client):
    data = _zip({"fp-patterns/SKILL.md": SKILL_MD, "../evil.txt": "越界条目"})
    r = await _upload(client, data)
    assert r.status_code == 422 and r.json()["error"] == "PluginError"
    assert "越界" in r.json()["detail"]
