#!/usr/bin/env python3
"""Report or archive duplicate bond calendar events.

Dry run by default. Pass --apply to archive extras (never hard-deletes) and to
point affected countdowns at the surviving event.

Duplicates are grouped by source countdown when present. Events created before
source_countdown_id existed (for example, old promote retries) can be matched by
plaintext title with --decrypt, which needs the app's encryption keys.
"""

import argparse
import datetime
import os
import sys
from collections import defaultdict

from bson.objectid import ObjectId
from dotenv import load_dotenv
from pymongo import MongoClient

load_dotenv()

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def group_duplicates(docs, decrypt_title=None):
    """Return {group_key: [docs]} for groups with more than one event."""
    groups = defaultdict(list)
    for doc in docs:
        source = doc.get('source_countdown_id')
        if source:
            key = ('countdown', str(doc.get('bond_id')), str(source))
        else:
            title = doc.get('title')
            if decrypt_title is not None:
                title = decrypt_title(doc) or title
            key = (
                'event',
                str(doc.get('bond_id')),
                doc.get('start_date'),
                doc.get('time') or '',
                str(doc.get('created_by') or ''),
                title,
            )
        groups[key].append(doc)
    return {key: value for key, value in groups.items() if len(value) > 1}


def choose_keeper(docs):
    """Keep the countdown-linked event, then the oldest, then the lowest id."""
    return min(
        docs,
        key=lambda doc: (
            0 if doc.get('source_countdown_id') else 1,
            str(doc.get('created_at') or ''),
            str(doc.get('_id')),
        ),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply', action='store_true', help='archive duplicates instead of only reporting')
    parser.add_argument('--bond-id', help='limit to one bond ObjectId')
    parser.add_argument('--decrypt', action='store_true', help='match old events by decrypted title (loads the app)')
    args = parser.parse_args()

    mongo_uri = os.environ.get('MONGODB_CONNECTION')
    if not mongo_uri:
        print('MONGODB_CONNECTION is not set.', file=sys.stderr)
        return 1

    if args.bond_id:
        try:
            bond_filter = ObjectId(args.bond_id)
        except Exception:
            print('--bond-id must be a valid ObjectId.', file=sys.stderr)
            return 1
    else:
        bond_filter = None

    client = MongoClient(mongo_uri, serverSelectionTimeoutMS=10000)
    db = client['echowithin_db']
    events = db['bond_events']
    countdowns = db['bond_countdowns']

    query = {'archived': {'$ne': True}}
    if bond_filter is not None:
        query['bond_id'] = bond_filter

    docs = list(events.find(query))
    decrypt_title = None
    if args.decrypt:
        import main as m
        app_context = m.app.app_context()
        app_context.push()
        decrypt_title = lambda doc: m.decrypt_bond_data(doc.get('title') or '', str(doc.get('bond_id')))

    duplicates = group_duplicates(docs, decrypt_title=decrypt_title)

    if not duplicates:
        print(f'No duplicate events found in {len(docs)} active event(s).')
        return 0

    now = datetime.datetime.now(datetime.timezone.utc)
    archived = 0
    repaired_countdowns = 0
    for key, group in sorted(duplicates.items(), key=lambda item: str(item[0])):
        keeper = choose_keeper(group)
        extras = [doc for doc in group if doc['_id'] != keeper['_id']]
        label = key[1] if len(key) > 1 else key[0]
        print(f'Group {label}: keep {keeper["_id"]}, duplicate(s) {", ".join(str(d["_id"]) for d in extras)}')
        if not args.apply:
            continue

        extra_ids = [doc['_id'] for doc in extras]
        events.update_many(
            {'_id': {'$in': extra_ids}},
            {'$set': {'archived': True, 'deduped_into': keeper['_id'], 'deduped_at': now}},
        )
        archived += len(extra_ids)

        if not keeper.get('source_countdown_id'):
            for doc in extras:
                if doc.get('source_countdown_id'):
                    events.update_one(
                        {'_id': keeper['_id']},
                        {'$set': {'source_countdown_id': doc['source_countdown_id']}},
                    )
                    keeper['source_countdown_id'] = doc['source_countdown_id']
                    break

        for doc in extras:
            source = doc.get('source_countdown_id')
            if not source:
                continue
            result = countdowns.update_one(
                {'_id': source, 'promoted_event_id': doc['_id']},
                {'$set': {'promoted_event_id': keeper['_id']}},
            )
            repaired_countdowns += result.modified_count

    if args.apply:
        print(f'Archived {archived} duplicate event(s); repaired {repaired_countdowns} countdown link(s).')
    else:
        print(f'Dry run: {sum(len(group) - 1 for group in duplicates.values())} duplicate(s) would be archived. Re-run with --apply.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
