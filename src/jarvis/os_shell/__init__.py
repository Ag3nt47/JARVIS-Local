"""Safe, opt-in foundations for the JARVIS spatial desktop shell.

Nothing in this package registers startup tasks, hides Windows UI, or launches a
worker at import time. Native effects are reached only through explicit adapters.
"""

from .config import ShellConfig, ShellConfigError, load_shell_config
from .guardrails import ActionTier, GuardrailBoundary, GuardrailError
from .monitors import DisplayInfo, MonitorRouter, Rect, WindowInfo
from .supervisor import Supervisor, WorkerSpec

__all__ = [
    "ActionTier",
    "DisplayInfo",
    "GuardrailBoundary",
    "GuardrailError",
    "MonitorRouter",
    "Rect",
    "ShellConfig",
    "ShellConfigError",
    "Supervisor",
    "WindowInfo",
    "WorkerSpec",
    "load_shell_config",
]
