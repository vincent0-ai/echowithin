"""Duplicate bond calendar event detection used by scripts/dedupe_bond_events.py."""

import os
import sys

from bson.objectid import ObjectId

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'scripts'))

from dedupe_bond_events import choose_keeper, group_duplicates  # noqa: E402


def _event(**overrides):
    doc = {
        '_id': ObjectId(),
        'bond_id': ObjectId(),
        'start_date': '2026-12-14',
        'time': '18:00',
        'created_by': ObjectId(),
        'title': 'encrypted-title',
    }
    doc.update(overrides)
    return doc


def test_promoted_duplicates_group_by_source_countdown():
    bond_id = ObjectId()
    source = ObjectId()
    first = _event(bond_id=bond_id, source_countdown_id=source)
    second = _event(bond_id=bond_id, source_countdown_id=source, title='other-ciphertext')

    groups = group_duplicates([first, second])

    assert len(groups) == 1
    assert set(doc['_id'] for doc in next(iter(groups.values()))) == {first['_id'], second['_id']}


def test_custom_duplicates_group_by_date_time_creator_and_title():
    bond_id = ObjectId()
    creator = ObjectId()
    first = _event(bond_id=bond_id, created_by=creator)
    second = _event(bond_id=bond_id, created_by=creator)

    groups = group_duplicates([first, second])

    assert len(groups) == 1


def test_decrypted_titles_group_old_promotions_with_different_ciphertext():
    bond_id = ObjectId()
    creator = ObjectId()
    first = _event(bond_id=bond_id, created_by=creator, title='cipher-one')
    second = _event(bond_id=bond_id, created_by=creator, title='cipher-two')

    groups = group_duplicates([first, second], decrypt_title=lambda doc: 'Birthday')

    assert len(groups) == 1
    assert set(doc['_id'] for doc in next(iter(groups.values()))) == {first['_id'], second['_id']}


def test_distinct_events_are_not_grouped():
    first = _event()
    second = _event(time='19:00')

    assert group_duplicates([first, second]) == {}


def test_keeper_prefers_the_countdown_linked_event():
    plain = _event()
    linked = _event(source_countdown_id=ObjectId())

    assert choose_keeper([plain, linked])['_id'] == linked['_id']


def test_keeper_prefers_the_oldest_then_lowest_id():
    older = _event(created_at='2026-01-01T00:00:00Z')
    newer = _event(created_at='2026-02-01T00:00:00Z')

    assert choose_keeper([newer, older])['_id'] == older['_id']
