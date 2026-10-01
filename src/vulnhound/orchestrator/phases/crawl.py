"""CRAWL：BFS 同源爬取 → sitemap 入 ctx。engine 系领地。

logout 排除等爬取策略全部经 deps.crawl_config（wiring 装配，Task 7）；
会话注入经 ctx.send_for（RECON 建立的 SessionInfo 闭包进出站）。
"""
from vulnhound.contracts.engine import SiteMap
from vulnhound.contracts.state import ScanPhase
from vulnhound.engine.crawler import Crawler
from vulnhound.orchestrator.phases.base import HandlerDeps
from vulnhound.orchestrator.scan_context import ScanContext
from vulnhound.orchestrator.scheduler import PhaseTask


class CrawlHandler:
    phase = ScanPhase.CRAWL

    def __init__(self, deps: HandlerDeps):
        self._deps = deps

    async def handle(self, ctx: ScanContext, task: PhaseTask) -> None:
        crawler = Crawler(ctx.send_for(task.scan_id), config=self._deps.crawl_config)
        ctx.sitemaps[task.scan_id] = await crawler.crawl(
            ctx.root, scan_id=task.scan_id)

    async def sitemap_for(self, ctx: ScanContext,
                          task: PhaseTask) -> SiteMap | None:
        """DETECT/VERIFY 缓存失配时按需重建（断点恢复语义沿用）。"""
        if task.scan_id not in ctx.sitemaps:
            await self.handle(ctx, task)
        return ctx.sitemaps.get(task.scan_id)
