"""引擎系（A 系领地）注册：爬取/检测/验证 + RECON 登录钩子。只许本系改此文件。"""
from vulnhound.contracts.state import ScanPhase

PHASES = {ScanPhase.RECON, ScanPhase.CRAWL, ScanPhase.DETECT, ScanPhase.VERIFY}
HANDLERS = [
    (ScanPhase.RECON, "vulnhound.orchestrator.phases.recon.ReconHandler"),
    (ScanPhase.CRAWL, "vulnhound.orchestrator.phases.crawl.CrawlHandler"),
    (ScanPhase.DETECT, "vulnhound.orchestrator.phases.detect.DetectHandler"),
    (ScanPhase.VERIFY, "vulnhound.orchestrator.phases.verify.VerifyHandler"),
]
