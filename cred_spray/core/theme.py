"""Cyclorama Dawn terminal colors and console construction."""

import os

from rich.console import Console
from rich.theme import Theme

RFS = {
    "bg": "#050507",
    "text": "#F4F5F8",
    "mute": "#B3B5C0",
    "steel": "#1F547A",
    "steel_ink": "#74B8E8",
    "beacon": "#F06E2B",
    "beacon_ink": "#FF9254",
    "signal": "#3DDC97",
    "amber": "#FFC247",
    "fault": "#FF5C6C",
    "line": "#62646D",
}

RFS_THEME = Theme(
    {
        "success": f"bold {RFS['signal']}",
        "failure": RFS["fault"],
        "error": RFS["fault"],
        "timeout": RFS["amber"],
        "locked": f"bold {RFS['fault']}",
        "open": RFS["steel_ink"],
        "skipped": RFS["mute"],
        "heading": f"bold {RFS['beacon_ink']}",
        "label": RFS["steel_ink"],
        "value": RFS["text"],
        "warn": RFS["amber"],
        "info": RFS["steel_ink"],
        "dim": RFS["mute"],
        "hit": f"bold {RFS['signal']}",
        "hit.cred": RFS["text"],
        "cmd": RFS["beacon_ink"],
        "table.header": f"bold {RFS['steel_ink']}",
        "table.service": RFS["steel_ink"],
        "table.target": RFS["text"],
        "table.user": RFS["beacon_ink"],
        "table.pass": RFS["text"],
        "table.msg": RFS["mute"],
    }
)


def create_console(**kwargs) -> Console:
    no_color = bool(os.environ.get("NO_COLOR")) or os.environ.get("TERM") == "dumb"
    return Console(theme=RFS_THEME, no_color=no_color, highlight=False, **kwargs)
