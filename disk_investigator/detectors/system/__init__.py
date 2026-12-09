"""
System detectors package.
"""

from .crash_dump import CrashDumpDetector
from .user_temp import UserTempDetector
from .windows_bloat import WindowsSystemBloatDetector

__all__ = ["UserTempDetector", "CrashDumpDetector", "WindowsSystemBloatDetector"]
