"""loader 校验矩阵：缺字段/坏枚举/重复 id/坏 YAML 逐条 fail-fast；七条全量快照；扩展性。"""

import textwrap

import pytest
from pydantic import ValidationError

from vulnhound.contracts.errors import PluginError
from vulnhound.contracts.vulndb import CheckDef
from vulnhound.vulndb import CheckRegistry, load_checks

MVP_IDS = [
    "cmd-injection", "file-inclusion", "file-upload",
    "sensitive-files", "sqli-blind-time", "sqli-error", "xss-reflected",
]


def _valid_yaml(check_id: str = "x-check") -> str:
    return textwrap.dedent(f"""\
        id: {check_id}
        name: 测试检测项
        severity: medium
        applies_to: [url]
        payloads: [".git/HEAD"]
        detector: detectors.sensitive.SensitiveFilesDetector
        verifier: verifiers.sensitive.SensitiveFilesVerifier
        remediation: 测试修复
        """)


def _write(tmp_path, name: str, content: str) -> None:
    (tmp_path / name).write_text(content, encoding="utf-8")


# —— 校验矩阵（每条非法输入对应一个明确错误）——

def test_missing_field_reports_file_and_path(tmp_path):
    _write(tmp_path, "a.yaml", "id: x-check\nname: 缺其余字段\n")
    with pytest.raises(PluginError) as e:
        load_checks(tmp_path)
    assert "a.yaml" in str(e.value) and "severity" in str(e.value)  # 带文件名与字段路径


def test_bad_enum_rejected(tmp_path):
    bad = _valid_yaml().replace("severity: medium", "severity: catastrophic")
    _write(tmp_path, "a.yaml", bad)
    with pytest.raises(PluginError):
        load_checks(tmp_path)


def test_bad_applies_to_rejected(tmp_path):
    bad = _valid_yaml().replace("applies_to: [url]", "applies_to: [websocket]")
    _write(tmp_path, "a.yaml", bad)
    with pytest.raises(PluginError) as e:
        load_checks(tmp_path)
    assert "applies_to" in str(e.value)


def test_duplicate_id_rejected_with_both_files(tmp_path):
    _write(tmp_path, "a.yaml", _valid_yaml("dup"))
    _write(tmp_path, "b.yaml", _valid_yaml("dup"))
    with pytest.raises(PluginError) as e:
        load_checks(tmp_path)
    assert "b.yaml" in str(e.value) and "a.yaml" in str(e.value)


def test_broken_yaml_rejected(tmp_path):
    _write(tmp_path, "a.yaml", "id: [unclosed\n  bad")
    with pytest.raises(PluginError) as e:
        load_checks(tmp_path)
    assert "YAML" in str(e.value)


def test_non_mapping_top_level_rejected(tmp_path):
    _write(tmp_path, "a.yaml", "- just\n- a\n- list\n")
    with pytest.raises(PluginError):
        load_checks(tmp_path)


def test_empty_directory_rejected(tmp_path):
    with pytest.raises(PluginError):
        load_checks(tmp_path)


def test_unresolvable_entrypoint_fails_at_registry(tmp_path):
    _write(tmp_path, "a.yaml", _valid_yaml().replace(
        "detectors.sensitive.SensitiveFilesDetector", "detectors.nope.MissingDetector"))
    defs = load_checks(tmp_path)  # loader 只管数据
    with pytest.raises(PluginError) as e:
        CheckRegistry(defs)  # 入口点绑定 fail-fast 在注册表
    assert "不可解析" in str(e.value)


# —— 全量快照（MVP 七条；字段级快照防漂移）——

def test_builtin_seven_checks_snapshot():
    defs = {c.id: c for c in load_checks()}
    assert sorted(defs) == MVP_IDS
    sev = {k: v.severity for k, v in defs.items()}
    assert sev == {
        "cmd-injection": "critical", "file-inclusion": "high", "file-upload": "critical",
        "sensitive-files": "medium", "sqli-blind-time": "high", "sqli-error": "high",
        "xss-reflected": "medium",
    }
    assert defs["sqli-error"].cwe == "CWE-89"
    assert "SLEEP(5)" in defs["sqli-blind-time"].payloads[0]
    assert "{canary}" in defs["xss-reflected"].payloads[0]
    assert all(v.remediation and v.references for v in defs.values())


def test_builtin_registry_binds_all_seven():
    reg = CheckRegistry.load()
    assert len(reg) == 7
    for check in reg.checks():
        det, ver = reg.make_detector(check.id), reg.make_verifier(check.id)
        assert det.check_id == check.id and ver.check_id == check.id


# —— 扩展性：加漏洞 = 加 YAML，不改任何代码 ——

def test_new_yaml_reuses_existing_classes_without_code_change(tmp_path):
    """复用现成 detector/verifier 类的新 YAML：零代码改动直接生效。"""
    _write(tmp_path, "extra-git.yaml", textwrap.dedent("""\
        id: git-config-leak
        name: git 配置泄露
        severity: high
        cwe: CWE-200
        applies_to: [url]
        payloads: [".git/config", ".git/index"]
        detector: detectors.sensitive.SensitiveFilesDetector
        verifier: verifiers.sensitive.SensitiveFilesVerifier
        remediation: 删除 .git 目录
        """))
    reg = CheckRegistry(load_checks(tmp_path))
    assert "git-config-leak" in [c.id for c in reg.checks()]
    assert reg.make_detector("git-config-leak").check.payloads == [".git/config", ".git/index"]


def test_third_party_entrypoint_via_full_dotted_path(tmp_path, monkeypatch):
    """第三方扩展位：完整 dotted 路径解析（相对 engine 解析失败后回退）。"""
    pkg = tmp_path / "vh_extra_checks"
    pkg.mkdir()
    (pkg / "__init__.py").write_text(
        "from vulnhound.contracts.vulndb import CheckDef\n"
        "from vulnhound.contracts.engine import BaselineResponse, CandidateFinding, Entry\n"
        "from vulnhound.contracts.protocols import EngineCtx\n"
        "class CustomDetector:\n"
        "    def __init__(self, check: CheckDef) -> None:\n"
        "        self.check = check\n"
        "        self.check_id = check.id\n"
        "    async def detect(self, entry: Entry, baseline: BaselineResponse, ctx: EngineCtx):\n"
        "        return []\n"
        "class CustomVerifier:\n"
        "    def __init__(self, check: CheckDef) -> None:\n"
        "        self.check = check\n"
        "        self.check_id = check.id\n"
        "    async def verify(self, candidate, ctx):\n"
        "        from vulnhound.contracts.engine import Verdict\n"
        "        return Verdict(candidate_id=candidate.id, result='inconclusive')\n",
        encoding="utf-8",
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    _write(tmp_path, "a.yaml", textwrap.dedent("""\
        id: custom-check
        name: 第三方检测项
        severity: low
        applies_to: [url]
        payloads: ["x"]
        detector: vh_extra_checks.CustomDetector
        verifier: vh_extra_checks.CustomVerifier
        remediation: 无
        """))
    reg = CheckRegistry(load_checks(tmp_path))
    assert isinstance(reg.make_detector("custom-check"), __import__(
        "vh_extra_checks", fromlist=["CustomDetector"]).CustomDetector)


def test_checkdef_requires_detector_verifier_strings():
    with pytest.raises(ValidationError):
        CheckDef(id="x", name="x", severity="low", applies_to=["url"],
                 payloads=["p"], remediation="r")  # 缺 detector/verifier
