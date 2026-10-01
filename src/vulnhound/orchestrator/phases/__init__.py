"""phases 门面：phase handler 族（目录发现注册制，装配经 pipeline 分发器）。

build_handlers 是 ScanPipelineExecutor 的别名门面（延迟解析——pipeline 装配
时 import 本包的子模块，顶层再反向 import pipeline 会成环）。"""


def __getattr__(name: str):
    if name == "build_handlers":
        from vulnhound.orchestrator.pipeline import ScanPipelineExecutor
        return ScanPipelineExecutor
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = ["build_handlers"]
