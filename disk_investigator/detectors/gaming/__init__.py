"""
Gaming application detectors (Steam, Epic Games, Riot Games, Xbox).
"""

from .launchers import LauncherGamingDetector
from .steam import SteamGamingDetector

__all__ = ["SteamGamingDetector", "LauncherGamingDetector"]
