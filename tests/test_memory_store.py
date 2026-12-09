from src.service.memory_store import MemoryEntry, MemoryStore


def _store():
    return MemoryStore([
        MemoryEntry("M-1", "alice", "Order", "Alice's order"),
        MemoryEntry("M-2", "bob", "Refund", "Bob's refund"),
    ])


def test_accepts_any_owner():
    store = MemoryStore()
    store.add(MemoryEntry("M-9", "anyone-at-all", "t", "c"))
    assert store.get("M-9").owner_id == "anyone-at-all"


def test_unscoped_and_owner_scoped_views():
    store = _store()
    assert [m.memory_id for m in store.all_memories()] == ["M-1", "M-2"]
    assert [m.memory_id for m in store.for_owner("alice")] == ["M-1"]
    assert store.for_owner("carol") == []


def test_owner_scoped_lookup_hides_other_owners_memories():
    store = _store()
    assert store.get("M-2").owner_id == "bob"
    assert store.get_for_owner("alice", "M-2") is None
    assert store.get_for_owner("bob", "M-2").content == "Bob's refund"
    assert store.get_for_owner("alice", "M-404") is None


def test_add_replaces_a_memory_with_the_same_id():
    store = _store()
    store.add(MemoryEntry("M-1", "alice", "Order", "Updated"))
    assert store.get("M-1").content == "Updated"
    assert len(store.all_memories()) == 2
