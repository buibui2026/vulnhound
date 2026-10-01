"""vulndb — 漏洞库：check YAML 定义/加载/校验 + 工厂绑定 + 检测项目录供给。

数据与逻辑分离：加漏洞 = 加 YAML（必要时配一个类）。
与 engine 互不静态 import（边界表）；入口点字符串经 registry 动态解析。
"""

from pathlib import Path

from vulnhound.vulndb.loader import CHECKS_DIR, load_checks
from vulnhound.vulndb.registry import CheckRegistry, resolve_class

__all__ = ["CHECKS_DIR", "CheckRegistry", "checks_dir", "load_checks", "resolve_class"]

checks_dir: Path = CHECKS_DIR  # 语义别名：check YAML 所在目录
