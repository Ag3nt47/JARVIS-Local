# JARVIS-OS safety foundation

JARVIS-OS is an opt-in desktop mode layered on JARVIS Local. It does not replace
`explorer.exe`, modify the Windows shell registry, register a scheduled task, or
hide a taskbar merely by being imported or installed.

The first foundation slice provides:

- strict, fail-closed JSON configuration under `config/os_shell.json`;
- a user-level worker supervisor with bounded restarts and guaranteed cleanup;
- pure monitor-routing policy keyed by a configured display identity, with
  recovery when an external display disappears or Windows reuses a window handle;
- a Windows adapter that distinguishes `Shell_TrayWnd` from secondary taskbars;
- fixed Tier 0/1/2 actions backed by the existing one-shot approval and audit services.

The shipped configuration is disabled. Startup registration, PySide6 UI,
wallpaper playback, voice inference, and external bridges are separate reviewed
slices. An enabled build must restore the primary taskbar in the supervisor's
cleanup stack, including exceptional shutdown.

## Permission tiers

Tier 0 contains bounded reads and reversible presentation operations. Tier 1
creates an exact approval request before workspace, cleanup, sandbox, or taskbar
changes. Tier 2 additionally requires a HUD or voice confirmation channel for
quarantine, firewall lockdown, model deletion, and live Cicero mutations.

All names are fixed in `os_shell/guardrails.py`; unknown actions fail closed.

Window enumeration also fails closed when Windows will not disclose a process
name. This keeps protected or higher-integrity windows out of automatic routing.

## Consilium bridge boundary

Consilium's current desktop commands are internal Tauri invocations, and its
port 8470 PeerLink protocol is for paired Consilium nodes. JARVIS must not read
Consilium state files or impersonate a PeerLink node. The council bar remains
disabled until Consilium exposes a narrow authenticated integration capability
for status, broadcast submission, and streamed public deliberation events.
