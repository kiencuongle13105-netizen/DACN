"""Interactive advance authorization of single-use benign WMI lab sessions.

The ordinary monitor and its Q5 model stay running. No background renewal,
arbitrary PID selection, persistent authorization, or forced termination.
"""
from __future__ import annotations

import os
import sys

from agent.external_lab import require
from agent.integrated_demo import IntegratedDemo


class ConsoleCommands:
    """Read only from the interactive Windows console, without a blocked thread."""
    def __init__(self):
        require(os.name == "nt" and sys.stdin is not None and sys.stdin.isatty(),
                "INTERACTIVE_WINDOWS_CONSOLE_REQUIRED")
        import msvcrt
        self.api = msvcrt
        self.buffer = ""
        self.invalid = False
        self.skip_extended = False

    def read(self):
        commands = []
        for _ in range(128):
            if not self.api.kbhit():
                break
            ch = self.api.getwch()
            if self.skip_extended:
                self.skip_extended = False
                continue
            if ch in ("\x00", "\xe0"):
                self.skip_extended = True
                self.invalid = True
                continue
            if ch in ("\r", "\n"):
                if not self.invalid and self.buffer == "ARM_WMI":
                    commands.append("ARM_WMI")
                elif self.buffer or self.invalid:
                    print("Unknown console command. Use ARM_WMI to register one new lab.", flush=True)
                self.buffer = ""
                self.invalid = False
            elif ch == "\b":
                self.buffer = self.buffer[:-1]
            elif ch == "\x1b":
                self.buffer = ""
                self.invalid = False
            elif ch.isascii() and ch.isprintable() and len(self.buffer) < 32:
                self.buffer += ch
            else:
                self.invalid = True
        return commands


class RearmableDemo:
    def __init__(self, cfg, ai, root, commands):
        self.cfg, self.ai, self.root = cfg, ai, root
        self.commands = commands
        self.scope = None

    @classmethod
    def open(cls, cfg, ai, root):
        console = ConsoleCommands()
        print("REARMABLE_DEMO_READY: ordinary monitoring is active; type ARM_WMI "
              "then Enter in this Agent console to authorize one new WMI test.", flush=True)
        return cls(cfg, ai, root, console)

    def remember_audit(self, event, data):
        if self.scope is not None and not self.scope.consumed:
            self.scope.remember_audit(event, data)

    def poll(self):
        """Only the ordinary worker can arm and use new scopes, sequentially."""
        active = self.scope is not None and not self.scope.consumed
        try:
            requests = self.commands.read()
        except Exception as exc:
            requests = []
            print("WMI console unavailable; no new scope authorized: " + type(exc).__name__, flush=True)
        if active:
            if "ARM_WMI" in requests:
                print("WMI_SCOPE_ALREADY_ACTIVE: no new authorization or extension.", flush=True)
            self.scope.poll()
            return
        # At most one registration per worker poll, never queue future permissions.
        if "ARM_WMI" not in requests:
            return
        try:
            self.scope = IntegratedDemo.arm(self.cfg, self.ai, self.root)
        except Exception as exc:
            print("WMI_ARM_REJECTED: " + type(exc).__name__ + ": " + str(exc)[:200], flush=True)
            return
        print("WMI_ARMED: run one default WMI Atomic test from the second console now.", flush=True)
