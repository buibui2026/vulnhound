"""engine — 扫描引擎（确定性核心）：爬虫/检测器×7/验证器/基线采集。

无 LLM 依赖（拔掉 agents 照常工作）；所有出站经注入的 GateSender
（唯一出站口，编排层包装 AuthGuard）；本包只 import contracts。
"""

from vulnhound.engine.baseline import fetch_baseline
from vulnhound.engine.crawler import CrawlConfig, Crawler
from vulnhound.engine.httpbuild import derived_canary

__all__ = ["CrawlConfig", "Crawler", "derived_canary", "fetch_baseline"]
