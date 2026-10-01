"""Jinja2 渲染：MD 默认 / HTML（autoescape 防报告 XSS）。

数据与模板分离（12-report）：渲染失败先落原始数据 JSON 再抛——报告永不丢数据。
"""

import json
from importlib import resources
from pathlib import Path
from typing import Literal

import jinja2

from vulnhound.report.assembler import ReportData

Format = Literal["md", "html"]

_NO_NARRATIVE = "本段无 AI 叙事（Report Agent 不可用或未提供）"
_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _load_template(name: str) -> str | None:
    """模板随包分发（templates/ 目录），可换文件实现报告定制。"""
    res = resources.files("vulnhound.report").joinpath("templates", name)
    return res.read_text() if res.is_file() else None


class ReportRenderer:
    """render(data, fmt) → 落盘路径；同 scan 同格式重复渲染即覆盖（refresh 语义）。"""

    def __init__(self, out_dir: str | Path = ".vh/reports"):
        self._out_dir = Path(out_dir)
        self._envs: dict[str, jinja2.Environment] = {}

    def render(self, data: ReportData, fmt: Format = "md") -> Path:
        try:
            template = self._env(fmt).get_template(f"report.{fmt}.j2")
            content = template.render(
                data=data,
                severity_pairs=sorted(
                    data.overview.confirmed_by_severity.items(),
                    key=lambda kv: _SEVERITY_ORDER.get(kv[0], 99),
                ),
                no_narrative=_NO_NARRATIVE,
            )
        except Exception:
            self._dump_raw(data)  # 报告永不丢数据：兜底 JSON 先落盘
            raise
        self._out_dir.mkdir(parents=True, exist_ok=True)
        path = self._out_dir / f"scan-{data.overview.scan_id}.{fmt}"
        path.write_text(content, encoding="utf-8")
        return path

    def _env(self, fmt: Format) -> jinja2.Environment:
        if fmt not in self._envs:
            self._envs[fmt] = jinja2.Environment(
                loader=jinja2.FunctionLoader(_load_template),
                autoescape=(fmt == "html"),  # MD 无执行语义；HTML 必须转义
                trim_blocks=True,
                lstrip_blocks=True,
            )
        return self._envs[fmt]

    def _dump_raw(self, data: ReportData) -> None:
        self._out_dir.mkdir(parents=True, exist_ok=True)
        dump = self._out_dir / f"scan-{data.overview.scan_id}.json"
        dump.write_text(json.dumps(
            json.loads(data.model_dump_json()), ensure_ascii=False, indent=2
        ), encoding="utf-8")
