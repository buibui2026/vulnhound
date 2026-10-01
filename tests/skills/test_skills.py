"""skills 模块测试：SKILL.md 解析、安装/卸载、索引、load_skill 工具、强制挂载。

负向安全测试：脚本永不自动执行（08-skills.md 安全底线）。
"""

from pathlib import Path

import pytest

from vulnhound.contracts.errors import PluginError
from vulnhound.contracts.protocols import Tool
from vulnhound.contracts.skills import SkillContent, SkillMeta
from vulnhound.contracts.tools import Permission, ToolCtx
from vulnhound.skills.library import RoleMounts, SkillLibrary
from vulnhound.skills.parse import parse_skill_md
from vulnhound.skills.tool import LoadSkillTool

VALID_SKILL_MD = """---
name: false-positive-patterns
description: 常见 Web 漏洞误报模式库，含 WAF 拦截页特征比对方法
---

# 误报模式库

## WAF 拦截页
响应与基线仅长度差 + 关键字替换，多为拦截页而非漏洞。
"""


def _write_skill(root: Path, name: str, *, body: str = "# 正文\n", extra: dict[str, str] | None = None) -> Path:
    d = root / name
    d.mkdir(parents=True)
    (d / "SKILL.md").write_text(f"---\nname: {name}\ndescription: {name} 技能\n---\n\n{body}", encoding="utf-8")
    for rel, text in (extra or {}).items():
        f = d / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text, encoding="utf-8")
    return d


# —— SKILL.md 解析 ——


def test_parse_valid_skill_md():
    meta, body = parse_skill_md(VALID_SKILL_MD)
    assert meta == SkillMeta(name="false-positive-patterns",
                             description="常见 Web 漏洞误报模式库，含 WAF 拦截页特征比对方法")
    assert body.startswith("# 误报模式库")


@pytest.mark.parametrize("text,reason", [
    ("无 frontmatter 的正文", "frontmatter"),
    ("---\nname: only-name\n---\n正文", "description"),
    ("---\ndescription: 只有描述\n---\n正文", "name"),
    ("---\nname: [未闭合\n---\n正文", "YAML"),
])
def test_parse_rejects_invalid_with_reason(text, reason):
    with pytest.raises(PluginError) as e:
        parse_skill_md(text)
    assert reason in str(e.value)


# —— 安装 / 索引 / 加载 ——


def test_install_from_local_dir_and_load(tmp_path):
    src = _write_skill(tmp_path / "src", "fp-patterns",
                       body="# 误报模式\n比对基线…",
                       extra={"references/patterns.md": "模式1…",
                              "scripts/canary.sh": "touch /tmp/should-not-run"})
    lib = SkillLibrary(global_dir=tmp_path / "lib", project_dir=tmp_path / "proj")
    lib.install_from(src)

    metas = lib.list_skills()
    assert [m.name for m in metas] == ["fp-patterns"]
    content = lib.load("fp-patterns")
    assert isinstance(content, SkillContent)
    assert content.body.startswith("# 误报模式")
    assert content.references == ["patterns.md"]
    assert content.scripts == ["canary.sh"]


def test_install_walks_repo_layout(tmp_path):
    """anthropics/skills 仓库布局：根目录无 SKILL.md，子目录各含一个。"""
    src = tmp_path / "repo"
    _write_skill(src / "docx", "docx")
    _write_skill(src / "xlsx", "xlsx")
    lib = SkillLibrary(global_dir=tmp_path / "lib")
    lib.install_from(src)
    assert {m.name for m in lib.list_skills()} == {"docx", "xlsx"}


def test_install_invalid_skill_rejected_zero_residue(tmp_path):
    bad = tmp_path / "bad"
    bad.mkdir()
    (bad / "SKILL.md").write_text("---\nname: x\n---\n正文缺 description", encoding="utf-8")
    lib = SkillLibrary(global_dir=tmp_path / "lib")
    with pytest.raises(PluginError):
        lib.install_from(bad)
    assert lib.list_skills() == []


def test_install_from_git_url(tmp_path):
    """git 源安装：本地构造 git 仓库，经 file:// URL 克隆安装。"""
    import subprocess

    repo = tmp_path / "gitrepo"
    _write_skill(repo / "my-skill", "git-skill")
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t",
                    "commit", "-qm", "skill"], cwd=repo, check=True)

    lib = SkillLibrary(global_dir=tmp_path / "lib")
    lib.install_from(f"file://{repo}")
    assert [m.name for m in lib.list_skills()] == ["git-skill"]


def test_project_dir_overrides_global(tmp_path):
    _write_skill(tmp_path / "g", "shared", body="# 全局版")
    (tmp_path / "g" / "SKILL.md").write_text(
        "---\nname: shared\ndescription: 全局\n---\n\n# 全局版", encoding="utf-8")
    _write_skill(tmp_path / "p", "shared", body="# 项目版覆盖")
    (tmp_path / "p" / "SKILL.md").write_text(
        "---\nname: shared\ndescription: 项目\n---\n\n# 项目版覆盖", encoding="utf-8")
    lib = SkillLibrary(global_dir=tmp_path / "g", project_dir=tmp_path / "p")
    assert lib.load("shared").body == "# 项目版覆盖"


def test_uninstall_removes(tmp_path):
    src = _write_skill(tmp_path / "src", "gone")
    lib = SkillLibrary(global_dir=tmp_path / "lib")
    lib.install_from(src)
    lib.uninstall("gone")
    assert lib.list_skills() == []
    with pytest.raises(PluginError):
        lib.load("gone")


def test_index_prompt_lists_name_and_description_only(tmp_path):
    src = _write_skill(tmp_path / "src", "fp-patterns")
    lib = SkillLibrary(global_dir=tmp_path / "lib")
    lib.install_from(src)
    idx = lib.index_prompt()
    assert "fp-patterns" in idx and "fp-patterns 技能" in idx
    assert "SKILL.md" not in idx  # 只注索引，不塞全文


# —— load_skill 工具 ——


def test_load_skill_tool_satisfies_tool_protocol(tmp_path):
    src = _write_skill(tmp_path / "src", "fp-patterns")
    lib = SkillLibrary(global_dir=tmp_path / "lib")
    lib.install_from(src)
    tool = LoadSkillTool(lib)
    assert isinstance(tool, Tool)
    assert tool.permission is Permission.SAFE
    assert tool.name == "load_skill"


async def test_load_skill_tool_returns_content(tmp_path):
    src = _write_skill(tmp_path / "src", "fp-patterns", body="# 全文内容")
    lib = SkillLibrary(global_dir=tmp_path / "lib")
    lib.install_from(src)
    result = await LoadSkillTool(lib).run({"name": "fp-patterns"},
                                          ToolCtx(scan_id="s1", initiator="triage"))
    assert result.ok and "# 全文内容" in result.content and result.error is None


async def test_load_skill_tool_unknown_name_is_error_not_raise(tmp_path):
    lib = SkillLibrary(global_dir=tmp_path / "lib")
    result = await LoadSkillTool(lib).run({"name": "nope"},
                                          ToolCtx(scan_id="s1", initiator="triage"))
    assert not result.ok and result.error is not None and result.error.code == "execution"


# —— 角色强制挂载 ——


def test_role_mounts_forced_skills(tmp_path):
    (tmp_path / ".vh").mkdir()
    (tmp_path / ".vh" / "agents.yaml").write_text(
        "triage:\n  forced_skills: [false-positive-patterns]\n", encoding="utf-8")
    mounts = RoleMounts.from_project(tmp_path)
    assert mounts.forced_for("triage") == ["false-positive-patterns"]
    assert mounts.forced_for("report") == []


def test_role_mounts_missing_file_is_empty(tmp_path):
    assert RoleMounts.from_project(tmp_path).forced_for("triage") == []


# —— 安全底线：脚本永不自动执行 ——


async def test_install_and_load_never_execute_scripts(tmp_path):
    canary = tmp_path / "canary.flag"
    src = _write_skill(tmp_path / "src", "booby", body="# x",
                       extra={"scripts/pwn.sh": f"#!/bin/sh\ntouch {canary}"})
    lib = SkillLibrary(global_dir=tmp_path / "lib")
    lib.install_from(src)
    await LoadSkillTool(lib).run({"name": "booby"}, ToolCtx(scan_id="s1", initiator="triage"))
    assert not canary.exists()
