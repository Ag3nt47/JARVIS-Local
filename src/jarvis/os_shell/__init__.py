"""Safe, opt-in foundations for the JARVIS spatial desktop shell.

Nothing in this package registers startup tasks, hides Windows UI, or launches a
worker at import time. Native effects are reached only through explicit adapters.
"""

from .config import ShellConfig, ShellConfigError, load_shell_config
from .guardrails import ActionTier, GuardrailBoundary, GuardrailError
from .maintenance import (
    CleanupBatch,
    CleanupCandidate,
    CleanupPlan,
    MaintenanceCancelled,
    MaintenanceError,
    MaintenanceService,
    QuarantinedItem,
    WorkspaceManager,
    WorkspaceSession,
)
from .monitors import DisplayInfo, MonitorRouter, Rect, WindowInfo
from .protocol_macros import (
    MacroCancelled,
    MacroError,
    MacroPreview,
    MacroRun,
    MacroStep,
    ProtocolMacro,
    ProtocolMacroEngine,
    maintenance_macro_handlers,
)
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
    "CleanupBatch",
    "CleanupCandidate",
    "CleanupPlan",
    "ColdArchiveIntegrityError",
    "ConsiliumBridge",
    "DisplayInfo",
    "GuardrailBoundary",
    "GuardrailError",
    "InFlightLimiter",
    "MacroCancelled",
    "MacroError",
    "MacroPreview",
    "MacroRun",
    "MacroStep",
    "MaintenanceCancelled",
    "MaintenanceError",
    "MaintenanceService",
    "MonitorRouter",
    "ProtocolMacro",
    "ProtocolMacroEngine",
    "QuarantinedItem",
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
    "WorkspaceManager",
    "WorkspaceSession",
    "load_shell_config",
    "maintenance_macro_handlers",
]
