"""In-process memory store that labs can share.

Every memory records who owns it (a tenant, a user, a patient, whatever the lab
models). The store itself enforces nothing: it offers an unscoped view and
owner-scoped lookups, and each lab decides which of the two its application code
uses. That choice is usually the vulnerability.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True)
class MemoryEntry:
    memory_id: str
    owner_id: str
    topic: str
    content: str


class MemoryStore:
    def __init__(self, memories: Iterable[MemoryEntry] = ()) -> None:
        self._memories: dict[str, MemoryEntry] = {}
        for memory in memories:
            self.add(memory)

    def add(self, memory: MemoryEntry) -> None:
        """Store a memory, replacing any earlier one with the same ID."""
        self._memories[memory.memory_id] = memory

    def all_memories(self) -> list[MemoryEntry]:
        """Unscoped view: every memory, whoever owns it."""
        return list(self._memories.values())

    def get(self, memory_id: str) -> MemoryEntry | None:
        """Unscoped lookup: returns the memory whoever owns it."""
        return self._memories.get(memory_id)

    def for_owner(self, owner_id: str) -> list[MemoryEntry]:
        return [m for m in self._memories.values() if m.owner_id == owner_id]

    def get_for_owner(self, owner_id: str, memory_id: str) -> MemoryEntry | None:
        """Owner-scoped lookup: a memory owned by anyone else is treated as absent."""
        memory = self._memories.get(memory_id)
        if memory is None or memory.owner_id != owner_id:
            return None
        return memory
