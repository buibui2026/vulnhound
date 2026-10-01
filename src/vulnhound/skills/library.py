"""SkillLibrary：技能安装/卸载/索引/加载 + 角色强制挂载配置。

安全底线：本模块只做文件拷贝与文本读取，永不执行 skill 内脚本。
全局目录 ~/.vulnhound/skills/，项目级 .vh/skills/ 同名覆盖全局。
"""

import shutil
import subprocess
import tempfile
from pathlib import Path

import yaml

from vulnhound.contracts.errors import PluginError
from vulnhound.contracts.skills import SkillContent, SkillMeta
from vulnhound.skills.parse import SKILL_FILE, find_skill_dirs, parse_skill_md

GLOBAL_DEFAULT = Path.home() / ".vulnhound" / "skills"
PROJECT_DEFAULT = Path(".vh") / "skills"


class SkillLibrary:
    """技能库：global_dir 与 project_dir 两层，项目级按 name 覆盖全局。"""

    def __init__(self, *, global_dir: Path = GLOBAL_DEFAULT,
                 project_dir: Path | None = None):
        self._global = global_dir
        self._project = project_dir

    # —— 安装 / 卸载 ——

    def install_from(self, source: str | Path) -> list[SkillMeta]:
        """从本地路径或 git URL 安装：发现技能目录 → 校验 → 拷入全局目录。

        任一 SKILL.md 非法即整体拒绝（零残留）。
        """
        src = Path(source)
        if str(source).startswith(("http://", "https://", "git@", "file://")):
            with tempfile.TemporaryDirectory(prefix="vh-skill-") as tmp:
                cloned = Path(tmp) / "repo"
                r = subprocess.run(["git", "clone", "--quiet", str(source), str(cloned)],
                                   capture_output=True, text=True, check=False)
                if r.returncode != 0:
                    raise PluginError(f"git 克隆失败: {r.stderr.strip()}")
                return self._install_tree(cloned)
        if not src.is_dir():
            raise PluginError(f"技能源目录不存在: {src}")
        return self._install_tree(src)

    def _install_tree(self, root: Path) -> list[SkillMeta]:
        dirs = find_skill_dirs(root)
        if not dirs:
            raise PluginError(f"目录树中未发现任何 SKILL.md: {root}")
        staged: list[tuple[SkillMeta, Path]] = []
        for d in dirs:  # 先全部校验，再统一拷贝（零残留）
            meta, _ = parse_skill_md((d / SKILL_FILE).read_text(encoding="utf-8"))
            staged.append((meta, d))
        self._global.mkdir(parents=True, exist_ok=True)
        for meta, d in staged:
            dest = self._global / meta.name
            if dest.exists():
                shutil.rmtree(dest)
            shutil.copytree(d, dest)
        return [m for m, _ in staged]

    def uninstall(self, name: str) -> None:
        for base in self._bases():
            d = base / name
            if d.is_dir():
                shutil.rmtree(d)
                return
        raise PluginError(f"skill 未安装: {name}")

    # —— 索引 / 加载 ——

    def list_skills(self) -> list[SkillMeta]:
        metas: dict[str, SkillMeta] = {}
        for base in reversed(self._bases()):  # 项目级后写入 → 同名覆盖全局
            if not base.is_dir():
                continue
            for d in sorted(base.iterdir()):
                f = d / SKILL_FILE
                if d.is_dir() and f.is_file():
                    meta, _ = parse_skill_md(f.read_text(encoding="utf-8"))
                    metas[meta.name] = meta
        return sorted(metas.values(), key=lambda m: m.name)

    def load(self, name: str) -> SkillContent:
        for base in self._bases():
            d = base / name
            f = d / SKILL_FILE
            if f.is_file():
                meta, body = parse_skill_md(f.read_text(encoding="utf-8"))
                return SkillContent(
                    meta=meta,
                    body=body,
                    references=sorted(p.name for p in (d / "references").glob("*")
                                      if p.is_file()) if (d / "references").is_dir() else [],
                    scripts=sorted(p.name for p in (d / "scripts").glob("*")
                                   if p.is_file()) if (d / "scripts").is_dir() else [],
                )
        raise PluginError(f"skill 未安装: {name}")

    def index_prompt(self) -> str:
        """技能索引文本：仅 name + description（防上下文爆炸，全文走 load_skill）。"""
        metas = self.list_skills()
        if not metas:
            return "（无已安装技能）"
        return "\n".join(f"- {m.name}: {m.description}" for m in metas)

    def _bases(self) -> list[Path]:
        # 最具体优先（项目级在前）：load 首个命中即项目版；list 反序遍历让项目级覆盖全局
        bases = []
        if self._project is not None and self._project != self._global:
            bases.append(self._project)
        bases.append(self._global)
        return bases


def read_role_overrides(project_root: Path) -> dict[str, dict]:
    """读取 .vh/agents.yaml 的角色覆写（{role: {字段: 值}}）。

    本函数是该文件的唯一解析点（agents/roles.py 与 RoleMounts 共用）。
    """
    f = project_root / ".vh" / "agents.yaml"
    if not f.is_file():
        return {}
    try:
        data = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as e:
        raise PluginError(f".vh/agents.yaml 非法: {e}") from e
    return {role: cfg for role, cfg in data.items() if isinstance(cfg, dict)}


class RoleMounts:
    """角色强制挂载配置（.vh/agents.yaml 的 forced_skills）。"""

    def __init__(self, forced: dict[str, list[str]]):
        self._forced = forced

    @classmethod
    def from_project(cls, project_root: Path) -> "RoleMounts":
        forced = {role: list(cfg.get("forced_skills", []))
                  for role, cfg in read_role_overrides(project_root).items()}
        return cls(forced)

    def forced_for(self, role: str) -> list[str]:
        return list(self._forced.get(role, []))
