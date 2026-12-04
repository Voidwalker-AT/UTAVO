"""Detectors for the discovery engine."""

from typing import Dict

from .base import BaseDetector, Detector, DetectorResult

detector_registry: Dict[str, Detector] = {}


def register_detector(detector: Detector) -> Detector:
    detector_registry[detector.name] = detector
    return detector


from .framework_detector import FrameworkDetector  # noqa: E402
from .language_detector import LanguageDetector  # noqa: E402
from .test_tool_detector import TestToolDetector  # noqa: E402

register_detector(LanguageDetector())
register_detector(FrameworkDetector())
register_detector(TestToolDetector())

__all__ = [
    "BaseDetector",
    "Detector",
    "DetectorResult",
    "FrameworkDetector",
    "LanguageDetector",
    "TestToolDetector",
    "detector_registry",
    "register_detector",
]
