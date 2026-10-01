"""智能系（M2 系领地）注册：analyze/triage/report。只许本系改此文件。"""
from vulnhound.contracts.state import ScanPhase

PHASES = {ScanPhase.ANALYZE, ScanPhase.TRIAGE, ScanPhase.REPORT}
HANDLERS = [
    (ScanPhase.ANALYZE, "vulnhound.orchestrator.phases.analyze.AnalyzeHandler"),
    (ScanPhase.TRIAGE, "vulnhound.orchestrator.phases.triage.TriageHandler"),
    (ScanPhase.REPORT, "vulnhound.orchestrator.phases.report.ReportHandler"),
]
