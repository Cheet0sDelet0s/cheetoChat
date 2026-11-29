"""Reusable registry for chat slash commands."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from typing import Callable


CommandHandler = Callable[[list[str]], None]
_COMMAND_NAME = re.compile(r"[a-zA-Z][a-zA-Z0-9_-]*\Z")


class CommandError(ValueError):
    """Raised when slash-command input cannot be dispatched."""


@dataclass(frozen=True)
class ChatCommand:
    name: str
    handler: CommandHandler
    description: str = ""
    usage: str = ""


class CommandRegistry:
    """Registers commands and dispatches slash-prefixed input to handlers."""

    def __init__(self) -> None:
        self._commands: dict[str, ChatCommand] = {}

    @property
    def commands(self) -> tuple[ChatCommand, ...]:
        """Return registered commands in name order."""
        return tuple(self._commands[name] for name in sorted(self._commands))

    def register(
        self,
        name: str,
        handler: CommandHandler,
        *,
        description: str = "",
        usage: str = "",
    ) -> None:
        """Register a command without its leading slash."""
        if not _COMMAND_NAME.fullmatch(name):
            raise ValueError(
                "Command names must start with a letter and contain only "
                "letters, numbers, underscores, or hyphens."
            )
        key = name.lower()
        if key in self._commands:
            raise ValueError(f"Command already registered: /{key}")
        self._commands[key] = ChatCommand(
            name=key,
            handler=handler,
            description=description,
            usage=usage,
        )

    def dispatch(self, text: str) -> bool:
        """Run a registered slash command; return False for regular messages."""
        if not text.startswith("/"):
            return False
        try:
            parts = shlex.split(text[1:])
        except ValueError as exc:
            raise CommandError(str(exc)) from exc
        if not parts:
            raise CommandError("Enter a command name after '/'.")

        name, *arguments = parts
        command = self._commands.get(name.lower())
        if command is None:
            raise CommandError(f"Unknown command: /{name}")
        command.handler(arguments)
        return True

    def format_help(self) -> str:
        """Format all registered commands for display."""
        if not self._commands:
            return "No commands registered."

        lines = ["Available commands:"]
        for command in self.commands:
            usage = command.usage or f"/{command.name}"
            if command.description:
                lines.append(f"{usage} - {command.description}")
            else:
                lines.append(usage)
        return "\n".join(lines)
