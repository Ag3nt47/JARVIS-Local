"""Safe, opt-in foundations for the JARVIS spatial desktop shell.

Nothing in this package registers startup tasks, hides Windows UI, or launches a
worker at import time. Native effects are reached only through explicit adapters.
"""

from .config import ShellConfig, ShellConfigError, load_shell_config
from .guardrails import ActionTier, GuardrailBoundary, GuardrailError
from .monitors import DisplayInfo, MonitorRouter, Rect, WindowInfo
from .storage_tiers import (
    ColdArchiveIntegrityError,
    StorageBackpressureError,
    StorageTierError,
    StorageTierPolicy,
    TieredMemoryStore,
)
from .subsystem_bridges import (
    AngeronaBridge,
    BoundedEventBuffer,
    BridgeApprovalError,
    BridgeBackpressureError,
    BridgeConnectionError,
    BridgeDisabledError,
    CiceroBridge,
    ConsiliumBridge,
    InFlightLimiter,
    ReconnectPolicy,
    ReconnectTracker,
    SubsystemBridgeError,
    SubsystemBridgeRegistry,
)
from .supervisor import Supervisor, WorkerSpec

__all__ = [
    "ActionTier",
    "AngeronaBridge",
    "BoundedEventBuffer",
    "BridgeApprovalError",
    "BridgeBackpressureError",
    "BridgeConnectionError",
    "BridgeDisabledError",
    "CiceroBridge",
    "ColdArchiveIntegrityError",
    "ConsiliumBridge",
    "DisplayInfo",
    "GuardrailBoundary",
    "GuardrailError",
    "InFlightLimiter",
    "MonitorRouter",
    "ReconnectPolicy",
    "ReconnectTracker",
    "Rect",
    "ShellConfig",
    "ShellConfigError",
    "StorageBackpressureError",
    "StorageTierError",
    "StorageTierPolicy",
    "SubsystemBridgeError",
    "SubsystemBridgeRegistry",
    "Supervisor",
    "TieredMemoryStore",
    "WindowInfo",
    "WorkerSpec",
    "load_shell_config",
]
