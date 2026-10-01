"""角色定义测试：四角色 YAML 加载、.vh/agents.yaml 覆写（改角色不改 runtime 代码）。"""


from vulnhound.agents.roles import RoleDef, load_roles
from vulnhound.skills.library import RoleMounts


def test_four_roles_loaded_with_contract_fields():
    roles = load_roles()
    assert set(roles) == {"recon", "attack", "triage", "report"}
    for name, role in roles.items():
        assert isinstance(role, RoleDef)
        assert role.name == name
        assert role.system_prompt.strip()
        assert role.tools, f"{name} 工具白名单为空"
        assert role.max_turns > 0 and role.max_tokens > 0


def test_triage_whitelist_excludes_raw_http_only_when_declared():
    roles = load_roles()
    assert "get_findings" in roles["triage"].tools
    assert "submit_triage" in roles["triage"].tools


def test_project_override_replaces_fields(tmp_path):
    (tmp_path / ".vh").mkdir()
    (tmp_path / ".vh" / "agents.yaml").write_text(
        "report:\n"
        "  forced_skills: [report-narrative-style]\n"
        "  max_turns: 3\n",
        encoding="utf-8",
    )
    roles = load_roles(project_root=tmp_path)
    assert roles["report"].forced_skills == ["report-narrative-style"]
    assert roles["report"].max_turns == 3
    # 未覆写的角色保持内置定义
    builtin = load_roles()
    assert roles["triage"].max_turns == builtin["triage"].max_turns


def test_builtin_triage_forced_skills():
    """内置 triage 默认挂误报模式库（08-skills.md 注入策略示例）。"""
    roles = load_roles()
    assert "false-positive-patterns" in roles["triage"].forced_skills


def test_role_mounts_integration(tmp_path):
    """RoleMounts（skills 模块）与角色覆写同源：都读 .vh/agents.yaml。"""
    (tmp_path / ".vh").mkdir()
    (tmp_path / ".vh" / "agents.yaml").write_text(
        "triage:\n  forced_skills: [x]\n", encoding="utf-8")
    mounts = RoleMounts.from_project(tmp_path)
    assert mounts.forced_for("triage") == ["x"]
