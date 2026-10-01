"""engine 检测器：统一 Detector 协议，经 vulndb 入口点字符串绑定。"""

from vulnhound.engine.detectors.cmd import CommandInjectionDetector
from vulnhound.engine.detectors.fileinc import FileInclusionDetector
from vulnhound.engine.detectors.sensitive import SensitiveFilesDetector
from vulnhound.engine.detectors.sqli import ErrorBasedDetector, TimeBasedDetector
from vulnhound.engine.detectors.upload import FileUploadDetector
from vulnhound.engine.detectors.xss import ReflectedXSSDetector

__all__ = [
    "CommandInjectionDetector",
    "ErrorBasedDetector",
    "FileInclusionDetector",
    "FileUploadDetector",
    "ReflectedXSSDetector",
    "SensitiveFilesDetector",
    "TimeBasedDetector",
]
