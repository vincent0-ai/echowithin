from flask import Blueprint, request, jsonify, render_template, redirect, url_for, flash, send_from_directory, abort, current_app, Response, session, has_request_context
from flask_login import login_required, current_user
from bson.objectid import ObjectId
import datetime, math, json, os, re, hashlib, random, secrets
from security import limits, get_client_ip
from cachetools import TTLCache

_user_interests_memory_cache = TTLCache(maxsize=256, ttl=300)
_bond_partners_memory_cache = TTLCache(maxsize=256, ttl=300)

bp = Blueprint('blog', __name__, template_folder='templates')


def _safe_count(coll, flt):
    """Return int count or 0 — guards against Mock/non-int return from count_documents."""
    try:
        return int(coll.count_documents(flt))
    except Exception:
        return 0


def _get_user_interest_profile(m, user):
    """Build a lightweight interest profile from saved and reacted posts."""
    if not user or not getattr(user, 'is_authenticated', False) or not hasattr(user, 'id'):
        return {}, {}

    user_id_str = str(user.id)
    cache_key = f"user_interests:{user_id_str}"
    cached_interests = _user_interests_memory_cache.get(cache_key)
    if not cached_interests and getattr(m, 'redis_cache', None):
        try:
            cached_data = m.redis_cache.get(cache_key)
            if cached_data:
                cached_interests = json.loads(cached_data)
                _user_interests_memory_cache[cache_key] = cached_interests
        except Exception:
            pass

    if cached_interests:
        return cached_interests.get('tags', {}), cached_interests.get('authors', {})

    tag_scores = {}
    author_scores = {}
    try:
        user_oid = ObjectId(user.id)
    except Exception:
        return tag_scores, author_scores

    try:
        user_doc = m.users_conf.find_one({'_id': user_oid}, {'saved_posts': 1}) or {}
        saved_ids = user_doc.get('saved_posts', []) or []
        saved_id_set = {str(sid) for sid in saved_ids}
        user_reaction_filters = [
            {f'reactions.{reaction}': user_id_str}
            for reaction in ('heart', 'wow', 'insightful', 'laugh', 'sad')
        ]
        interest_query = {'$or': user_reaction_filters + [{'_id': {'$in': saved_ids[:50]}}]}
        interest_posts = list(m.posts_conf.find(
            interest_query,
            {'tags': 1, 'author_id': 1, 'reactions': 1}
        ).limit(100))

        for p in interest_posts:
            reactions_dict = p.get('reactions', {})
            has_reacted = False
            if isinstance(reactions_dict, dict):
                for uids in reactions_dict.values():
                    if user_id_str in (uids or []):
                        has_reacted = True
                        break

            weight = (3.0 if has_reacted else 0.0) + (4.0 if str(p.get('_id')) in saved_id_set else 0.0)
            if weight <= 0:
                continue

            for tag in p.get('tags') or []:
                tag_scores[tag] = tag_scores.get(tag, 0.0) + weight
            author_id = p.get('author_id')
            if author_id and str(author_id) != user_id_str:
                author_scores[str(author_id)] = author_scores.get(str(author_id), 0.0) + weight
    except Exception:
        return {}, {}

    if tag_scores or author_scores:
        profile_payload = {'tags': tag_scores, 'authors': author_scores}
        _user_interests_memory_cache[cache_key] = profile_payload
        if getattr(m, 'redis_cache', None):
            try:
                m.redis_cache.setex(cache_key, 300, json.dumps(profile_payload))
            except Exception:
                pass

    return tag_scores, author_scores


def _get_bond_partner_ids(m, user):
    """Return active bond partner IDs for feed personalization (cached 5 minutes)."""
    if not user or not getattr(user, 'is_authenticated', False) or not hasattr(user, 'id'):
        return set()

    try:
        user_oid = ObjectId(user.id)
    except Exception:
        return set()

    cache_key = f"bond_partners:{user.id}"
    cached = _bond_partners_memory_cache.get(cache_key)
    if cached is not None:
        return set(cached)
    if getattr(m, 'redis_cache', None):
        try:
            cached_data = m.redis_cache.get(cache_key)
            if cached_data is not None:
                partner_ids = set(json.loads(cached_data))
                _bond_partners_memory_cache[cache_key] = partner_ids
                return partner_ids
        except Exception:
            pass

    partner_ids = set()
    try:
        query = {
            '$or': [
                {'user_a_id': user_oid},
                {'user_b_id': user_oid},
                {'user1_id': user_oid},
                {'user2_id': user_oid},
            ],
            'status': 'active'
        }
        for bond in m.bonds_conf.find(query, {'user_a_id': 1, 'user_b_id': 1, 'user1_id': 1, 'user2_id': 1}):
            a_id = bond.get('user_a_id') or bond.get('user1_id')
            b_id = bond.get('user_b_id') or bond.get('user2_id')
            partner_id = b_id if str(a_id) == str(user_oid) else a_id
            if partner_id:
                partner_ids.add(str(partner_id))
    except Exception:
        pass

    _bond_partners_memory_cache[cache_key] = partner_ids
    if getattr(m, 'redis_cache', None):
        try:
            m.redis_cache.setex(cache_key, 300, json.dumps(list(partner_ids)))
        except Exception:
            pass

    return partner_ids


def calculate_post_gravity_score(post, now_utc, partner_ids=None, user_tag_scores=None, user_author_scores=None):
    """Score engagement with a nonzero freshness floor and existing affinity boosts."""
    likes = post.get('likes_count', 0) or 0
    comments = post.get('comment_count', 0) or 0
    shares = post.get('share_count', 0) or 0
    views = post.get('view_count', 0) or 0

    eng_points = (likes * 1.5) + (comments * 2.5) + (shares * 3.0) + min(views * 0.05, 5.0) + 1.0

    p_time = post.get('timestamp')
    if p_time:
        if p_time.tzinfo is None:
            p_time = p_time.replace(tzinfo=datetime.timezone.utc)
        age_hours = max((now_utc - p_time).total_seconds() / 3600.0, 0.0)
    else:
        age_hours = 24.0

    age_days = age_hours / 24.0
    freshness = FEED_FRESHNESS_FLOOR + (1.0 - FEED_FRESHNESS_FLOOR) / (1.0 + age_days / FEED_FRESHNESS_DAYS)
    gravity_score = max(eng_points, FEED_BASE_SCORE_MIN) * freshness

    # 1. Partner boost (+60%)
    author_id_str = str(post.get('author_id', ''))
    if partner_ids and author_id_str in partner_ids:
        gravity_score *= 1.60

    # 2. Tag interest affinity boost (up to +75%)
    if user_tag_scores:
        matching_tags = sum(1 for tag in (post.get('tags') or []) if tag in user_tag_scores)
        if matching_tags > 0:
            gravity_score *= (1.0 + min(matching_tags * 0.25, 0.75))

    # 3. Preferred author boost (up to +60%)
    if user_author_scores and author_id_str in user_author_scores:
        gravity_score *= 1.0 + min(float(user_author_scores.get(author_id_str, 0)) * 0.08, 0.60)

    return gravity_score


def apply_author_diversity(posts, max_per_author=2, target_count=10):
    """Limits any single author to max_per_author in the top feed to ensure variety."""
    selected = []
    author_counts = {}
    deferred = []

    for p in posts:
        aid = str(p.get('author_id') or p.get('author') or '')
        cnt = author_counts.get(aid, 0)
        if cnt < max_per_author:
            selected.append(p)
            author_counts[aid] = cnt + 1
            if len(selected) >= target_count:
                break
        else:
            deferred.append(p)

    if len(selected) < target_count and deferred:
        for p in deferred:
            selected.append(p)
            if len(selected) >= target_count:
                break

    return selected


# The feed is small enough that every public post should stay reachable through
# pagination. The cap only protects memory if the archive grows unexpectedly.
FEED_CANDIDATE_LIMIT = 2000
BLOG_FEED_PAGE_SIZE = 15
FEED_ORDER_TTL_SECONDS = 30 * 60
FEED_SEEN_TTL_SECONDS = 14 * 24 * 60 * 60
FEED_SEEN_PENALTY_BASE = 0.6
FEED_SEEN_PENALTY_FLOOR = 0.15
FEED_JITTER_MIN = 0.75
FEED_JITTER_MAX = 1.25
FEED_FRESHNESS_FLOOR = 0.35
FEED_FRESHNESS_DAYS = 30.0
FEED_BASE_SCORE_MIN = 0.01
FEED_REDISCOVERY_INTERVAL = 4
FEED_REDISCOVERY_AGE_DAYS = 30
FEED_NEW_POST_AGE_HOURS = 48
FEED_AUTHOR_LOOKAHEAD = 20


def _feed_sort_key(post):
    """Stable feed order: score, then newest timestamp, then ObjectId."""
    timestamp = post.get('timestamp')
    if timestamp is not None:
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=datetime.timezone.utc)
        timestamp_rank = timestamp.timestamp()
    else:
        timestamp_rank = 0.0
    try:
        id_rank = int(str(post.get('_id') or ''), 16)
    except (TypeError, ValueError):
        id_rank = 0
    return (-float(post.get('_feed_score') or 0.0), -timestamp_rank, -id_rank)


def _balance_by_author(posts):
    """Limit author runs to two using a bounded look-ahead."""
    remaining, balanced = list(posts), []
    while remaining:
        last = [str(p.get('author_id') or p.get('author') or '') for p in balanced[-2:]]
        author = str(remaining[0].get('author_id') or remaining[0].get('author') or '')
        if len(last) == 2 and last[0] == last[1] == author:
            index = next((i for i, p in enumerate(remaining[1:FEED_AUTHOR_LOOKAHEAD + 1], 1)
                          if str(p.get('author_id') or p.get('author') or '') != author), None)
            if index is None:
                balanced.extend(remaining)
                break
            balanced.append(remaining.pop(index))
        else:
            balanced.append(remaining.pop(0))
    return balanced


def _feed_seed(value=None):
    return value if value and re.fullmatch(r'[A-Za-z0-9_-]{1,64}', value) else secrets.token_urlsafe(12)


def _feed_viewer_id(user):
    if user and getattr(user, 'is_authenticated', False) and hasattr(user, 'id'):
        return f'user:{user.id}'
    if not has_request_context():
        return 'guest:anonymous'
    if 'blog_feed_viewer_id' not in session:
        session['blog_feed_viewer_id'] = secrets.token_urlsafe(24)
    return f'guest:{session["blog_feed_viewer_id"]}'


def _feed_seeded_factor(seed, post_id):
    digest = hashlib.sha256(f'{seed}:{post_id}'.encode('utf-8')).digest()
    return random.Random(int.from_bytes(digest[:8], 'big')).uniform(FEED_JITTER_MIN, FEED_JITTER_MAX)


def _utc_timestamp(value):
    return value.replace(tzinfo=datetime.timezone.utc) if value.tzinfo is None else value.astimezone(datetime.timezone.utc)


def _insert_rediscovery(posts, seen_counts, now_utc):
    pool, selected = list(posts), []
    while pool:
        if (len(selected) + 1) % FEED_REDISCOVERY_INTERVAL == 0:
            index = next((i for i, post in enumerate(pool)
                          if seen_counts.get(str(post.get('_id')), 0) == 0 and post.get('timestamp')
                          and (now_utc - _utc_timestamp(post['timestamp'])).total_seconds()
                          >= FEED_REDISCOVERY_AGE_DAYS * 86400), None)
            if index is not None:
                selected.append(pool.pop(index))
                continue
        selected.append(pool.pop(0))
    return selected


def _pagination_window(page, total_pages):
    """Page numbers to render, with None marking an ellipsis gap."""
    if total_pages <= 1:
        return []
    visible = {1, total_pages}
    visible.update(range(max(1, page - 1), min(total_pages, page + 1) + 1))
    pages = []
    previous = 0
    for number in sorted(visible):
        if previous and number - previous > 1:
            pages.append(None)
        pages.append(number)
        previous = number
    return pages


def _inject_comment_counts(m, posts):
    """Attach live comment counts so comment engagement ranks correctly."""
    slugs = [p.get('slug') for p in posts if p.get('slug')]
    if not slugs:
        return
    counts = {}
    try:
        for doc in m.comments_conf.aggregate([
            {'$match': {'post_slug': {'$in': slugs}, 'is_deleted': {'$ne': True}}},
            {'$group': {'_id': '$post_slug', 'count': {'$sum': 1}}},
        ]):
            counts[doc.get('_id')] = doc.get('count', 0)
    except Exception:
        return
    for p in posts:
        p['comment_count'] = counts.get(p.get('slug'), 0)


def _get_feed_candidate_pool(m):
    """DB-heavy candidate gathering, cached briefly and shared across feeds/users.

    Returns raw post documents (no scores): scoring and personalization happen per
    request so every user gets a fresh ordering while the expensive queries stay
    cached. Comment counts are joined here so comments influence ranking even when
    a post's stored counter is stale.
    """
    cache_key = "feedpool_base"
    cached = m.blog_feed_cache.get(cache_key)
    if cached:
        return cached

    public_filter = m.get_public_posts_filter()
    pinned_posts = list(
        m.posts_conf.find({'is_pinned': True, **public_filter})
        .sort([('pinned_at', -1), ('_id', -1)])
    )
    pinned_ids = [p['_id'] for p in pinned_posts]

    # Rank the whole public archive, not a recent slice. Posts are rare here, so
    # limiting the pool used to make older posts unreachable from pagination.
    candidates = list(
        m.posts_conf.find({'_id': {'$nin': pinned_ids}, **public_filter})
        .sort([('timestamp', -1), ('_id', -1)])
        .limit(FEED_CANDIDATE_LIMIT)
    )
    _inject_comment_counts(m, candidates)

    payload = {'pinned_posts': pinned_posts, 'candidates': candidates}
    m.blog_feed_cache[cache_key] = payload
    return payload


def get_blog_feed_page(feed_type='trending', page=1, user=None, seed=None):
    """Return one server-rendered page of the ranked blog feed.

    A Redis cached ID order keeps all pages stable for a viewer and seed.
    """
    import main as m
    if not feed_type:
        feed_type = 'trending'
    feed_type = feed_type.lower()
    if feed_type not in ('trending', 'for_you'):
        feed_type = 'trending'

    now_utc = datetime.datetime.now(datetime.timezone.utc)
    seed = _feed_seed(seed)
    viewer_id = _feed_viewer_id(user)
    redis_client = getattr(m, 'redis_cache', None)
    redis_available = redis_client is not None
    order_key = f'blogfeed:order:{viewer_id}:{feed_type}:{seed}'
    try:
        cached_ids = redis_client.get(order_key) if redis_client else None
    except Exception:
        redis_available = False
        cached_ids = None

    pool = _get_feed_candidate_pool(m)
    if not cached_ids:
        try:
            pool_posts = pool['pinned_posts'] + pool['candidates']
            pool_ids = [ObjectId(str(post['_id'])) for post in pool_posts if ObjectId.is_valid(str(post.get('_id')))]
            public_filter = m.get_public_posts_filter({'_id': {'$in': pool_ids}})
            visible = {str(post['_id']): post for post in m.posts_conf.find(public_filter)}
            pool = {
                'pinned_posts': [post for post in pool['pinned_posts'] if str(post['_id']) in visible],
                'candidates': [post for post in pool['candidates'] if str(post['_id']) in visible],
            }
        except Exception:
            pool = {'pinned_posts': [], 'candidates': []}
    is_logged_in = bool(user and getattr(user, 'is_authenticated', False) and hasattr(user, 'id'))
    partner_ids = set()
    user_tag_scores = {}
    user_author_scores = {}
    if feed_type == 'for_you' and is_logged_in and redis_available:
        partner_ids = _get_bond_partner_ids(m, user)
        user_tag_scores, user_author_scores = _get_user_interest_profile(m, user)

    seen_counts = {}
    if redis_available:
        try:
            seen_posts = pool['pinned_posts'] + pool['candidates']
            pipe = redis_client.pipeline()
            for post in seen_posts:
                pipe.get(f'blogfeed:seen:{viewer_id}:{post.get("_id")}')
            counts = pipe.execute()
            seen_counts = {str(post.get('_id')): int(count or 0)
                           for post, count in zip(seen_posts, counts)}
        except Exception:
            redis_available = False
            cached_ids = None
            seen_counts = {}
            partner_ids = set()
            user_tag_scores = {}
            user_author_scores = {}

    ranked = None
    if cached_ids:
        try:
            if isinstance(cached_ids, str):
                cached_ids = json.loads(cached_ids)
            object_ids = [ObjectId(value) for value in cached_ids if ObjectId.is_valid(value)]
            public_filter = m.get_public_posts_filter({'_id': {'$in': object_ids}})
            current_posts = list(m.posts_conf.find(public_filter))
            by_id = {str(post.get('_id')): post for post in current_posts}
            ranked = [dict(by_id[value]) for value in cached_ids if value in by_id]
        except Exception:
            ranked = []

    if ranked is None:
        candidates = []
        for post in pool['candidates']:
            candidate = dict(post)
            score = calculate_post_gravity_score(
                candidate, now_utc,
                partner_ids=partner_ids or None,
                user_tag_scores=user_tag_scores or None,
                user_author_scores=user_author_scores or None
            )
            post_id = str(candidate.get('_id'))
            count = seen_counts.get(post_id, 0) if redis_available else 0
            score *= max(FEED_SEEN_PENALTY_FLOOR, FEED_SEEN_PENALTY_BASE ** count)
            score *= _feed_seeded_factor(seed, post_id)
            candidate['_feed_score'] = max(score, FEED_BASE_SCORE_MIN)
            candidates.append(candidate)
        candidates.sort(key=_feed_sort_key)
        fresh = [p for p in candidates if seen_counts.get(str(p.get('_id')), 0) == 0
                 and p.get('timestamp') and 0 <= (now_utc - _utc_timestamp(p['timestamp'])).total_seconds()
                 < FEED_NEW_POST_AGE_HOURS * 3600]
        fresh.sort(key=lambda post: -_utc_timestamp(post['timestamp']).timestamp())
        fresh_ids = {str(p.get('_id')) for p in fresh}
        candidates = fresh + [p for p in candidates if str(p.get('_id')) not in fresh_ids]
        candidates = _insert_rediscovery(candidates, seen_counts, now_utc)
        candidates = _balance_by_author(candidates)
        ranked = [dict(p) for p in pool['pinned_posts']] + candidates
        for post in ranked:
            post.pop('_feed_score', None)
        if redis_available:
            try:
                redis_client.setex(order_key, FEED_ORDER_TTL_SECONDS,
                                   json.dumps([str(post.get('_id')) for post in ranked]))
            except Exception:
                redis_available = False

    total_posts = len(ranked)
    total_pages = max(1, math.ceil(total_posts / BLOG_FEED_PAGE_SIZE))
    try:
        page = int(page or 1)
    except (TypeError, ValueError):
        page = 1
    page = max(1, min(page, total_pages))

    start = (page - 1) * BLOG_FEED_PAGE_SIZE
    page_posts = ranked[start:start + BLOG_FEED_PAGE_SIZE]
    if redis_available:
        try:
            pipe = redis_client.pipeline()
            for post in page_posts:
                seen_key = f'blogfeed:seen:{viewer_id}:{post.get("_id")}'
                pipe.incr(seen_key)
                pipe.expire(seen_key, FEED_SEEN_TTL_SECONDS)
            pipe.execute()
        except Exception:
            pass
    with current_app.app_context():
        prepared = m.prepare_posts([dict(p) for p in page_posts])
    return prepared, page, total_pages, total_posts


@bp.route("/blog")
def blog():
    import main as m
    query = request.args.get('query', None)
    page = request.args.get('page', 1, type=int) or 1
    if page < 1:
        page = 1

    if query is not None:
        query_str = query.strip()
        if not query_str:
            return redirect(url_for('blog.blog'))
        posts_per_page = BLOG_FEED_PAGE_SIZE
        search_results = []
        total_posts = 0

        # Primary: Typesense full-text search across titles, content, tags, author_username
        if m._t.ts_posts:
            try:
                search_params = {
                    'q': query_str,
                    'query_by': 'title,content,tags,author_username',
                    'per_page': posts_per_page,
                    'page': page,
                    'highlight_full_fields': 'title,content',
                    'highlight_start_tag': '<mark class="search-highlight">',
                    'highlight_end_tag': '</mark>',
                }
                search_result = m._t._ts_search('posts', search_params)
                total_posts = search_result.get('found', 0)
                total_pages = max(1, math.ceil(total_posts / posts_per_page))
                if page > total_pages:
                    page = total_pages
                    search_params['page'] = page
                    search_result = m._t._ts_search('posts', search_params)
                hits = search_result.get('hits', [])
                doc_ids = [h.get('document', {}).get('id') for h in hits if h.get('document', {}).get('id')]
                valid_ids = [ObjectId(did) for did in doc_ids if ObjectId.is_valid(did)]
                if valid_ids:
                    public_filter = m.get_public_posts_filter({'_id': {'$in': valid_ids}})
                    mongo_posts = {str(p['_id']): p for p in m.posts_conf.find(public_filter)}
                    ordered_posts = [mongo_posts[did] for did in doc_ids if did in mongo_posts]
                    with current_app.app_context():
                        search_results = m.prepare_posts(ordered_posts)
            except Exception as e:
                current_app.logger.warning(f'Typesense blog search error, falling back to MongoDB: {e}')
                search_results = []
                total_posts = 0

        # Fallback: MongoDB text / regex search if Typesense is unavailable or errored
        if not search_results and not (m._t.ts_posts and total_posts == 0):
            try:
                search_filter = m.get_public_posts_filter({"$text": {"$search": query_str}})
                total_posts = _safe_count(m.posts_conf, search_filter)
                if total_posts == 0:
                    escaped_q = re.escape(query_str)
                    search_filter = m.get_public_posts_filter({
                        "$or": [
                            {"title": {"$regex": escaped_q, "$options": "i"}},
                            {"content": {"$regex": escaped_q, "$options": "i"}},
                            {"tags": {"$regex": escaped_q, "$options": "i"}},
                            {"author": {"$regex": escaped_q, "$options": "i"}},
                        ]
                    })
                    total_posts = _safe_count(m.posts_conf, search_filter)
                total_pages = max(1, math.ceil(total_posts / posts_per_page))
                page = min(page, total_pages)
                skip = (page - 1) * posts_per_page
                raw_results = list(m.posts_conf.find(search_filter).sort('timestamp', -1).skip(skip).limit(posts_per_page))
                with current_app.app_context():
                    search_results = m.prepare_posts(raw_results)
            except Exception as fallback_e:
                current_app.logger.error(f'MongoDB fallback blog search error: {fallback_e}')

        total_pages = max(1, math.ceil(total_posts / posts_per_page))
        page = min(page, total_pages)
        page_title = f"Search results for '{query_str}'"
        if page > 1:
            page_title += f" - Page {page}"
        page_description = f"Displaying search results for '{query_str}' on EchoWithin."
        canonical_url = url_for('blog.blog', query=query_str, _external=True)
        if page > 1:
            canonical_url = url_for('blog.blog', query=query_str, page=page, _external=True)
        return render_template(
            "blog.html",
            posts=search_results,
            active_page='blog',
            page=page,
            total_pages=total_pages,
            pagination_pages=_pagination_window(page, total_pages),
            total_posts=total_posts,
            query=query_str,
            title=page_title,
            description=page_description,
            canonical_url=canonical_url,
        )

    feed_tab = (request.args.get('tab') or 'trending').strip().lower()
    if feed_tab == 'latest':
        feed_tab = 'trending'
    if feed_tab not in ('trending', 'for_you'):
        feed_tab = 'trending'
    seed_arg = request.args.get('s')
    seed = _feed_seed(seed_arg)
    if seed_arg != seed:
        params = {'s': seed}
        if page > 1:
            params['page'] = page
        if feed_tab != 'trending':
            params['tab'] = feed_tab
        return redirect(url_for('blog.blog', **params))
    user_for_feed = current_user if (current_user.is_authenticated and not getattr(current_user, 'is_guest', False)) else None
    latest_posts_prepared, page, total_pages, total_posts = get_blog_feed_page(
        feed_type=feed_tab, page=page, user=user_for_feed, seed=seed
    )
    page_title = "EchoWithin Blog - Community & Collaboration"
    if page > 1:
        page_title = f"EchoWithin Blog - Page {page}"
    page_description = "Explore the latest posts, collaborative discussions, and ideas from the EchoWithin community."
    canonical_params = {}
    if feed_tab != 'trending':
            canonical_params['tab'] = feed_tab
    if page > 1:
        canonical_params['page'] = page
    canonical_url = url_for('blog.blog', _external=True, **canonical_params)
    return render_template(
        "blog.html",
        latest_posts=latest_posts_prepared,
        active_page='blog',
        feed_tab=feed_tab,
        page=page,
        total_pages=total_pages,
        pagination_pages=_pagination_window(page, total_pages),
        total_posts=total_posts,
        title=page_title,
        description=page_description,
        canonical_url=canonical_url,
    )


@bp.route("/blog/all")
@login_required
def all_posts():
    """Displays a paginated list of all blog posts with optimized performance."""
    import main as m
    selected_tag = request.args.get('tag', None)
    page = request.args.get('page', 1, type=int)
    posts_per_page = 10

    # Build the filter query ensuring suppressed posts are excluded
    extra_filter = {}
    if selected_tag:
        extra_filter['tags'] = selected_tag
    filter_query = m.get_public_posts_filter(extra_filter)

    total_posts = _safe_count(m.posts_conf, filter_query)
    total_pages = math.ceil(total_posts / posts_per_page)
    skip = (page - 1) * posts_per_page

    posts = []

    # When tag is selected, use simple efficient query
    if selected_tag:
        filtered_posts = list(m.posts_conf.find(filter_query).sort('timestamp', -1).skip(skip).limit(posts_per_page))
        with current_app.app_context():
            posts = m.prepare_posts(filtered_posts)
    elif current_user.is_authenticated:
        # --- OPTIMIZED personalized feed ---
        user_id = ObjectId(current_user.id)
        user_id_str = str(current_user.id)

        # Try to get cached interest profile from memory or Redis (cache for 5 minutes)
        cache_key = f"user_interests:{user_id_str}"
        cached_interests = _user_interests_memory_cache.get(cache_key)
        if not cached_interests and m.redis_cache:
            try:
                cached_data = m.redis_cache.get(cache_key)
                if cached_data:
                    cached_interests = json.loads(cached_data)
                    _user_interests_memory_cache[cache_key] = cached_interests
            except Exception:
                pass

        tag_scores = {}
        author_scores = {}

        if cached_interests:
            tag_scores = cached_interests.get('tags', {})
            author_scores = cached_interests.get('authors', {})
        else:
            # Build interest profile with limited queries
            WEIGHT_LIKED = 3.0
            WEIGHT_SAVED = 4.0

            # Get user's liked and saved posts in ONE query via user document
            user_doc = m.users_conf.find_one({'_id': user_id}, {'saved_posts': 1})
            saved_ids = user_doc.get('saved_posts', []) if user_doc else []

            # Combine interacted + saved lookup in one query (limit to 100 most recent for performance)
            interest_query = {'$or': [
                {'reactions.heart': user_id_str},
                {'reactions.wow': user_id_str},
                {'reactions.insightful': user_id_str},
                {'reactions.laugh': user_id_str},
                {'reactions.sad': user_id_str},
                {'_id': {'$in': saved_ids[:50]}}  # Limit saved posts lookup
            ]}
            interest_posts = list(m.posts_conf.find(interest_query, {'tags': 1, 'author_id': 1, 'reactions': 1}).limit(100))

            for p in interest_posts:
                # Check if user reacted (any reaction type)
                has_reacted = False
                reactions_dict = p.get('reactions', {})
                if isinstance(reactions_dict, dict):
                    for uids in reactions_dict.values():
                        if user_id_str in uids:
                            has_reacted = True
                            break
                is_saved = p.get('_id') in saved_ids
                weight = (WEIGHT_LIKED if has_reacted else 0) + (WEIGHT_SAVED if is_saved else 0)

                for t in p.get('tags', []):
                    tag_scores[t] = tag_scores.get(t, 0) + weight
                a = p.get('author_id')
                if a and str(a) != user_id_str:
                    author_scores[str(a)] = author_scores.get(str(a), 0) + weight

            # Cache the interest profile
            if tag_scores or author_scores:
                profile_payload = {'tags': tag_scores, 'authors': author_scores}
                _user_interests_memory_cache[cache_key] = profile_payload
                if m.redis_cache:
                    try:
                        m.redis_cache.setex(cache_key, 300, json.dumps(profile_payload))
                    except Exception:
                        pass

        if not tag_scores and not author_scores:
            # Cold-start: authenticated user with no interaction history
            # Show top-by-engagement posts instead of plain timestamp sort
            import random
            import math as math_module

            cold_pool = list(m.posts_conf.find(filter_query).sort('timestamp', -1).limit(30))
            now_cold = datetime.datetime.now(datetime.timezone.utc)
            for p in cold_pool:
                likes = p.get('likes_count', 0) or 0
                shares = p.get('share_count', 0) or 0
                eng = (likes * 3) + (shares * 4)
                p_time = p.get('timestamp')
                recency_mult = 1.0
                if p_time:
                    if p_time.tzinfo is None:
                        p_time = p_time.replace(tzinfo=datetime.timezone.utc)
                    days_old = (now_cold - p_time).total_seconds() / 86400
                    recency_mult = max(0.3, 1.0 - (math_module.log1p(days_old) / 10))
                p['_cold_score'] = eng * recency_mult
            cold_pool.sort(key=lambda x: x.get('_cold_score', 0), reverse=True)
            page_posts = cold_pool[skip : skip + posts_per_page]
            for p in page_posts:
                p.pop('_cold_score', None)

            with current_app.app_context():
                posts = m.prepare_posts(page_posts)
        else:
            # Fetch a larger pool of recent posts for global personalization
            # Dynamic pool size ensures pagination beyond page 5 works correctly
            pool_size = max(50, skip + posts_per_page)
            
            # Use simple find().sort().limit() for the pool
            pool_cursor = m.posts_conf.find(filter_query).sort('timestamp', -1).limit(pool_size)
            all_pool_posts = list(pool_cursor)
            
            # Build set of slugs for batch comment counting (avoid unnecessary URL generation)
            slugs_for_counts = [p.get('slug') for p in all_pool_posts if p.get('slug')]
            counts_map = {}
            if slugs_for_counts:
                pipeline = [
                    {'$match': {'post_slug': {'$in': slugs_for_counts}, 'is_deleted': False}},
                    {'$group': {'_id': '$post_slug', 'count': {'$sum': 1}}}
                ]
                for doc in m.comments_conf.aggregate(pipeline):
                    counts_map[doc['_id']] = doc.get('count', 0)
            
            # Score ALL posts in the pool
            now = datetime.datetime.now(datetime.timezone.utc)
            for p in all_pool_posts:
                # Inject comment count early for scoring
                p['comment_count'] = counts_map.get(p.get('slug'), 0)
                
                score = 0.0
                # Tag matching
                for t in p.get('tags', []):
                    if t in tag_scores:
                        score += tag_scores[t] * 2
                # Author matching
                aid = str(p.get('author_id', ''))
                if aid in author_scores:
                    score += author_scores[aid] * 3
                # Engagement score (capped)
                likes = p.get('likes_count', 0) or 0
                comments = p['comment_count']
                engagement = (comments * m.ENGAGEMENT_WEIGHTS['comment']) + (likes * m.ENGAGEMENT_WEIGHTS['reaction'])
                score += min(engagement, 30)
                # Recency boost
                post_time = p.get('timestamp')
                if post_time:
                    if post_time.tzinfo is None:
                        post_time = post_time.replace(tzinfo=datetime.timezone.utc)
                    hours_old = (now - post_time).total_seconds() / 3600
                    recency = max(0, 1 - (hours_old / (24 * 7)))
                    score += recency * 5
                p['_score'] = score

            # Sort entire pool by score
            all_pool_posts.sort(key=lambda x: x.get('_score', 0), reverse=True)
            
            # Select the specific page from the sorted pool
            page_posts = all_pool_posts[skip : skip + posts_per_page]
            
            with current_app.app_context():
                posts = m.prepare_posts(page_posts)
    else:
        # Anonymous users: simple timestamp-sorted feed with slight randomization
        import random

        # Efficient paginated query
        page_posts = list(m.posts_conf.find(filter_query).sort('timestamp', -1).skip(skip).limit(posts_per_page))

        # Light shuffle for variety (keep first 2 fixed)
        if len(page_posts) > 2:
            top_two = page_posts[:2]
            rest = page_posts[2:]
            random.shuffle(rest)
            page_posts = top_two + rest

        with current_app.app_context():
            posts = m.prepare_posts(page_posts)

    # Get all unique tags for the dropdown (cached)
    tags_cache_key = 'all_post_tags'
    all_tags = None
    if m.redis_cache:
        try:
            cached_tags = m.redis_cache.get(tags_cache_key)
            if cached_tags:
                all_tags = json.loads(cached_tags)
        except Exception:
            pass

    if all_tags is None:
        all_tags = m.posts_conf.distinct('tags')
        if m.redis_cache:
            try:
                m.redis_cache.setex(tags_cache_key, 300, json.dumps(all_tags))
            except Exception:
                pass

    if selected_tag:
        page_title = f"Posts tagged '{selected_tag}' - EchoWithin"
        page_description = f"Browse all posts tagged with '{selected_tag}'."
    else:
        page_title = "All Posts - EchoWithin"
        page_description = "Browse through all posts from the EchoWithin community."

    return render_template("all_posts.html", posts=posts, active_page='blog', page=page, total_pages=total_pages, title=page_title, description=page_description, all_tags=sorted([t for t in all_tags if t is not None]), selected_tag=selected_tag)


@bp.route('/api/posts')
def get_all_posts_json():
    import main as m
    try:
        # Fetch all public posts with necessary fields
        all_posts = list(m.posts_conf.find(m.get_public_posts_filter(), {
            '_id': 1, 'title': 1, 'slug': 1, 'content': 1, 'author': 1, 
            'author_id': 1, 'timestamp': 1, 'image_url': 1, 'image_urls': 1, 
            'image_public_ids': 1, 'image_status': 1, 'video_url': 1, 
            'likes_count': 1, 'share_count': 1, 'reactions': 1, 'is_pinned': 1
        }))
        
        # Convert ObjectId and datetime to strings and add the post URL
        for post in all_posts:
            post['_id'] = str(post['_id'])
            post['author_id'] = str(post.get('author_id'))
            if post.get('timestamp'):
                # Ensure it's timezone-aware if naive
                t = post['timestamp']
                if t.tzinfo is None:
                    t = t.replace(tzinfo=datetime.timezone.utc)
                # Format to local-like timezone format if needed or original format
                post['timestamp'] = t.strftime('%b %d, %Y at %I:%M %p')
            post['url'] = url_for('blog.view_post', slug=post['slug'], _external=True)
            
        return jsonify(all_posts)
    except Exception as e:
        current_app.logger.error(f"Error in get_all_posts_json: {e}")
        return jsonify({"error": "Could not retrieve posts"}), 500


@bp.route('/api/posts/top-by-comments')
def get_top_posts_json():
    import main as m
    import math as math_module
    
    # Check Redis cache first (cache for 2 minutes)
    cache_key = 'top_posts_by_engagement'
    if m.redis_cache:
        try:
            cached = m.redis_cache.get(cache_key)
            if cached:
                return jsonify(json.loads(cached))
        except Exception:
            pass

    try:
        # Use aggregation pipeline for efficient server-side processing
        pipeline = [
            # Stage 0: Filter out suppressed/moderated posts
            {'$match': m.get_public_posts_filter()},
            # Stage 1: Project only needed fields
            {'$project': {
                '_id': 1, 'title': 1, 'slug': 1, 'content': 1, 'author': 1, 'author_id': 1,
                'timestamp': 1, 'image_url': 1, 'image_urls': 1, 'image_public_ids': 1,
                'image_status': 1, 'video_url': 1, 'likes_count': 1,
                'share_count': 1, 'view_count': 1, 'reactions': 1, 'is_pinned': 1
            }},
            # Stage 2: Lookup comment counts
            {'$lookup': {
                'from': 'comments',
                'let': {'slug': '$slug'},
                'pipeline': [
                    {'$match': {'$expr': {'$eq': ['$post_slug', '$$slug']}, 'is_deleted': False}},
                    {'$count': 'count'}
                ],
                'as': 'comment_data'
            }},
            # Stage 3: Add computed fields
            {'$addFields': {
                'comment_count': {'$ifNull': [{'$arrayElemAt': ['$comment_data.count', 0]}, 0]},
                'likes_safe': {'$ifNull': ['$likes_count', 0]},
                'shares_safe': {'$ifNull': ['$share_count', 0]},
                'views_safe': {'$ifNull': ['$view_count', 0]}
            }},
            # Stage 4: Calculate raw engagement score
            {'$addFields': {
                'raw_engagement': {
                    '$add': [
                        {'$multiply': ['$comment_count', m.ENGAGEMENT_WEIGHTS['comment']]},
                        {'$multiply': ['$likes_safe', m.ENGAGEMENT_WEIGHTS['reaction']]},
                        {'$multiply': ['$shares_safe', m.ENGAGEMENT_WEIGHTS['share']]},
                        {'$multiply': ['$views_safe', m.ENGAGEMENT_WEIGHTS['view']]}
                    ]
                }
            }},
            # Stage 5: Sort by raw engagement and limit for top candidates
            {'$sort': {'raw_engagement': -1}},
            {'$limit': 50},
            # Stage 6: Remove lookup helper field
            {'$project': {'comment_data': 0, 'likes_safe': 0, 'shares_safe': 0, 'views_safe': 0}}
        ]

        posts = list(m.posts_conf.aggregate(pipeline))

        # Apply log dampening + time decay (like home page hot posts)
        now = datetime.datetime.now(datetime.timezone.utc)
        results = []

        for post in posts:
            if not post.get('slug'):
                continue

            comment_count = post.get('comment_count', 0)
            likes = post.get('likes_count', 0) or 0
            shares = post.get('share_count', 0) or 0
            views = post.get('view_count', 0) or 0
            raw_engagement = post.get('raw_engagement', 0)

            post_time = post.get('timestamp')
            if post_time:
                if post_time.tzinfo is None:
                    post_time = post_time.replace(tzinfo=datetime.timezone.utc)
                age_hours = (now - post_time).total_seconds() / 3600
            else:
                age_hours = 0

            # Log dampening on engagement (prevents early high-engagement posts from dominating)
            engagement_score = math_module.log1p(raw_engagement) * 10
            # Time decay denominator: (age_hours + 8)^1.2 - score drops as post ages
            time_decay = math_module.pow(age_hours + 8, 1.2)
            # Recency boost for very new posts
            recency_boost = 1.5 if age_hours < 2 else (1.2 if age_hours < 6 else 1.0)

            final_score = recency_boost * (engagement_score + 1) / time_decay

            # Format for JSON response
            post['_id'] = str(post['_id'])
            post['author_id'] = str(post.get('author_id'))
            post['timestamp'] = post_time.strftime('%b %d, %Y at %I:%M %p') if post_time else None
            post['url'] = url_for('blog.view_post', slug=post['slug'], _external=True)
            post['comment_count'] = comment_count
            post['likes_count'] = likes
            post['share_count'] = shares
            post['view_count'] = views
            post['engagement_score'] = round(final_score, 2)

            post.pop('raw_engagement', None)
            results.append(post)

        results.sort(key=lambda x: x['engagement_score'], reverse=True)
        results = results[:20]

        # Batch-enrich with premium status and achievements
        result_author_ids = list(set(ObjectId(r['author_id']) for r in results if r.get('author_id')))
        premium_set = set()
        if result_author_ids:
            for u in m.users_conf.find({'_id': {'$in': result_author_ids}}, {'account_tier': 1, 'premium_until': 1, 'join_date': 1}):
                if m.get_user_tier(u) == 'premium':
                    premium_set.add(str(u['_id']))
        for r in results:
            aid = r.get('author_id')
            r['author_is_premium'] = aid in premium_set if aid else False
            r['author_achievements'] = m.get_active_achievements(ObjectId(aid)) if aid else []

        if m.redis_cache:
            try:
                m.redis_cache.setex(cache_key, 120, json.dumps(results, default=str))
            except Exception:
                pass

        return jsonify(results)
    except Exception as e:
        current_app.logger.error(f"Error in get_top_posts_json: {e}")
        return jsonify({'error': 'Could not retrieve top posts'}), 500


@bp.route('/api/posts/hot')
def get_hot_posts_json():
    import main as m
    try:
        # Fetch recent posts to calculate scores on (e.g., last 7 days)
        seven_days_ago = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=7)
        recent_posts = list(m.posts_conf.find(
            m.get_public_posts_filter({'created_at': {'$gte': seven_days_ago}}),
            {'_id': 1, 'title':1, 'slug':1, 'content':1, 'author':1, 'author_id':1, 'timestamp':1, 'created_at': 1, 'view_count': 1, 'image_url':1, 'image_urls':1, 'likes_count': 1, 'share_count': 1, 'reactions': 1}
        ))

        # Get comment counts for these posts
        slugs = [p['slug'] for p in recent_posts if p.get('slug')]
        comment_counts = {doc['_id']: doc.get('count', 0) for doc in m.comments_conf.aggregate([
            {'$match': {'post_slug': {'$in': slugs}, 'is_deleted': False}},
            {'$group': {'_id': '$post_slug', 'count': {'$sum': 1}}}
        ])}

        # Calculate hot score for each post
        scored_posts = []
        for post in recent_posts:
            if not post.get('slug'):
                continue
            comment_count = comment_counts.get(post['slug'], 0)
            post['hot_score'] = m.calculate_hot_score(post, comment_count)
            post['comment_count'] = comment_count
            post['_id'] = str(post['_id'])
            post['author_id'] = str(post.get('author_id'))
            
            # Formatting timestamp
            post_time = post.get('created_at') or post.get('timestamp')
            if post_time:
                if post_time.tzinfo is None:
                    post_time = post_time.replace(tzinfo=datetime.timezone.utc)
                post['timestamp'] = post_time.strftime('%b %d, %Y at %I:%M %p')
            else:
                post['timestamp'] = None
                
            post['url'] = url_for('blog.view_post', slug=post['slug'], _external=True)
            post['likes_count'] = post.get('likes_count', 0)
            post['share_count'] = post.get('share_count', 0)

            scored_posts.append(post)

        # Sort by hot score and return top 20
        scored_posts.sort(key=lambda p: p['hot_score'], reverse=True)
        return jsonify(scored_posts[:20])
    except Exception as e:
        current_app.logger.error(f"Error in get_hot_posts_json: {e}")
        return jsonify({'error': 'Could not retrieve hot posts'}), 500


@bp.route('/api/posts/my-commented')
@login_required
def get_my_commented_posts_json():
    """
    Returns text posts relevant to the user's activity:
    1. Posts AUTHORED by the user that have comments.
    2. Posts AUTHORED BY OTHERS where someone replied to the user's comment.

    Sorted by most recent relevant activity.
    Unread status is determined by User.last_activity_check.
    """
    import main as m
    try:
        user_id = ObjectId(current_user.id)
        count_only = request.args.get('count_only') == '1'

        # Get the timestamp when user last clicked "Mark all as read" (or default to old date)
        # IMPORTANT: Query directly from DB to avoid stale cached values in current_user
        user_doc = m.users_conf.find_one({'_id': user_id}, {'last_activity_check': 1})
        last_check = user_doc.get('last_activity_check') if user_doc else None
        if not last_check:
            # Default to 30 days ago if never checked, to avoid marking everything since beginning of time as unread
            last_check = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=30)

        if last_check.tzinfo is None:
            last_check = last_check.replace(tzinfo=datetime.timezone.utc)

        # --- 1. Fetch User's Own Posts with Comments ---
        # (Same logic as before, but unread logic changes)
        # --- 1. Fetch User's Own Posts with Comments ---
        # (Hybrid logic: unread if newer than global check AND newer than author_last_viewed)
        own_posts_pipeline = [
            {'$match': {'author_id': user_id}},
            {'$lookup': {
                'from': 'comments',
                'let': {'post_slug': '$slug', 'owner_id': '$author_id'},
                'pipeline': [
                    {'$match': {
                        '$expr': {
                            '$and': [
                                {'$eq': ['$post_slug', '$$post_slug']},
                                {'$ne': ['$is_deleted', True]},
                                # CRITICAL: Exclude the post author's own comments from unread calculation
                                {'$ne': ['$author_id', '$$owner_id']}
                            ]
                        }
                    }},
                    {'$sort': {'created_at': -1}}
                ],
                'as': 'post_comments'
            }},
            # Only include posts that have comments from OTHER users
            {'$match': {'post_comments.0': {'$exists': True}}},
            {'$addFields': {
                'comment_count': {'$size': '$post_comments'},
                'latest_activity': {'$max': '$post_comments.created_at'},
            }},
            # IMPORTANT: Sort by latest activity BEFORE limiting
            {'$sort': {'latest_activity': -1}},
            {'$limit': 50}
        ]
        
        if count_only:
            own_posts_pipeline.append({'$project': {'_id': 1, 'slug': 1, 'author_id': 1, 'latest_activity': 1, 'post_comments.created_at': 1}})
            
        own_posts = list(m.posts_conf.aggregate(own_posts_pipeline))

        for p in own_posts:
            p['activity_type'] = 'comment_on_my_post'

        # --- 2. Fetch Posts where others replied to User's comments ---
        relevant_replies = []
        pipeline_replies = [
            {'$match': {'author_id': user_id}},
            {'$lookup': {
                'from': 'comments',
                'localField': '_id',
                'foreignField': 'parent_id',
                'as': 'replies'
            }},
            {'$unwind': '$replies'},
            {'$match': {
                'replies.author_id': {'$ne': user_id},
                'replies.is_deleted': {'$ne': True}
            }},
            {'$group': {
                '_id': '$post_slug',
                'latest_reply': {'$max': '$replies.created_at'},
                'reply_count': {'$sum': 1}
            }}
        ]
        replies_grouped = list(m.comments_conf.aggregate(pipeline_replies))

        slugs = [g['_id'] for g in replies_grouped]
        if slugs:
            if count_only:
                reply_map = {g['_id']: g for g in replies_grouped}
                light_posts = list(m.posts_conf.find({'slug': {'$in': slugs}}, {'_id': 1, 'slug': 1, 'author_id': 1}))
                for p in light_posts:
                    if str(p.get('author_id')) == current_user.id:
                        continue
                    reply_data = reply_map.get(p['slug'])
                    p['latest_activity'] = reply_data['latest_reply']
                    p['activity_type'] = 'reply_to_my_comment'
                    relevant_replies.append(p)
            else:
                # C. Fetch the actual posts with comment counts
                replies_pipeline = [
                    {'$match': {'slug': {'$in': slugs}}},
                    {'$lookup': {
                        'from': 'comments',
                        'let': {'post_slug': '$slug'},
                        'pipeline': [
                            {'$match': {
                                '$expr': {'$eq': ['$post_slug', '$$post_slug']},
                                'is_deleted': {'$ne': True}
                            }},
                            {'$count': 'count'}
                        ],
                        'as': 'comment_count_data'
                    }},
                    {'$addFields': {
                        'comment_count': {'$ifNull': [{'$arrayElemAt': ['$comment_count_data.count', 0]}, 0]}
                    }}
                ]
                reply_posts_cursor = m.posts_conf.aggregate(replies_pipeline)
                reply_map = {g['_id']: g for g in replies_grouped}

                for p in reply_posts_cursor:
                    # Only include if it's NOT my own post (already covered above)
                    if str(p.get('author_id')) == current_user.id:
                        continue

                    reply_data = reply_map.get(p['slug'])
                    p['latest_activity'] = reply_data['latest_reply']
                    p['activity_type'] = 'reply_to_my_comment'
                    # p['extra_info'] = f"{reply_data['reply_count']} new replies"
                    relevant_replies.append(p)

        # --- 3. Fetch Surprise Unlock Notifications ---
        unlock_notifs = list(m.unlock_notifications_conf.find(
            {'owner_id': ObjectId(current_user.id)},
            sort=[('unlocked_at', -1)],
            limit=20
        ))
        
        # OPTIMIZATION: Batch-fetch all user docs and note docs for unlock notifications
        # instead of individual find_one() calls per notification
        _unlock_user_ids = list(set(ObjectId(n['unlocked_by']) for n in unlock_notifs if n.get('unlocked_by')))
        _unlock_users_map = {}
        if not count_only and _unlock_user_ids:
            for u in m.users_conf.find({'_id': {'$in': _unlock_user_ids}}, {'username': 1}):
                _unlock_users_map[str(u['_id'])] = u.get('username', 'Someone')

        _unlock_note_ids = list(set(n['note_id'] for n in unlock_notifs if n.get('note_id')))
        _unlock_notes_map = {}
        if not count_only and _unlock_note_ids:
            for n in m.personal_posts_conf.find(
                {'_id': {'$in': _unlock_note_ids}},
                {'reference': 1, 'content': 1, 'user_id': 1, 'content_owner_id': 1, 'owner_id': 1, 'source_owner_id': 1, 'saved_from_owner_id': 1, 'source_note_id': 1}
            ):
                _unlock_notes_map[n['_id']] = n

        unlock_activities = []
        for notif in unlock_notifs:
            u_id = notif.get('unlocked_by')
            # Exclude self-activity: owners should never see notifications about unlocking their own notes
            if u_id and str(u_id) == str(current_user.id):
                continue
            u_name = _unlock_users_map.get(str(u_id), notif.get('unlocked_by_name', 'Someone')) if u_id else notif.get('unlocked_by_name', 'Someone')

            unlock_activities.append({
                '_id': notif['_id'],
                'note_id': notif.get('note_id'),
                'activity_type': 'surprise_unlocked',
                'latest_activity': notif['unlocked_at'],
                'share_id': notif.get('share_id'),
                'unlocked_by_name': u_name,
                'unlocked_by': u_id,
                'surprise_theme': notif.get('surprise_theme', 'none'),
                'is_read': notif.get('is_read', False),
                'unlocked_at': notif['unlocked_at']
            })

        # --- 4. Merge and Sort ---
        all_activities = own_posts + relevant_replies + unlock_activities

        # Sort by latest activity descending
        all_activities.sort(key=lambda x: x.get('latest_activity', datetime.datetime.min), reverse=True)

        # Limit to 20 items
        all_activities = all_activities[:20]

        # --- 5. Fetch Per-User View Timestamps ---
        post_ids = [post['_id'] for post in all_activities if post.get('activity_type') != 'surprise_unlocked']
        user_views = list(m.user_post_views_conf.find({
            'user_id': user_id,
            'post_id': {'$in': post_ids}
        }))
        user_view_map = {v['post_id']: v['last_viewed'] for v in user_views}

        # --- 6. Process for JSON Response ---
        unread_count = 0
        result_posts = []

        for post in all_activities:
            # Handle surprise unlock notifications separately
            if post.get('activity_type') == 'surprise_unlocked':
                activity_time = post.get('unlocked_at')
                if activity_time and activity_time.tzinfo is None:
                    activity_time = activity_time.replace(tzinfo=datetime.timezone.utc)
                
                is_unread = not post.get('is_read', False)
                if is_unread:
                    # Also check against last_check
                    if activity_time and activity_time > last_check:
                        unread_count += 1
                    else:
                        is_unread = False
                
                theme_labels = {
                    'valentine': 'Valentine',
                    'birthday': 'Birthday',
                    'anniversary': 'Anniversary',
                    'celebration': 'Celebration'
                }
                theme = post.get('surprise_theme', 'none')
                theme_label = theme_labels.get(theme, 'Surprise')
                
                u_name = post.get('unlocked_by_name', 'Someone')
                u_id = post.get('unlocked_by')
                
                # Use batch-fetched note data instead of individual queries
                note_title = "Shared note"
                if post.get('note_id'):
                    note = _unlock_notes_map.get(post['note_id'])
                    if note:
                        ref = note.get('reference', '').strip()
                        if ref:
                            note_title = ref
                        else:
                            try:
                                decrypted = m._decrypt_note_record(note)
                                if decrypted:
                                    first_half = decrypted[:50].split('\n')[0].replace('#', '').strip()
                                    note_title = first_half if first_half else "Shared note"
                            except Exception:
                                note_title = "Encrypted note"
                            
                if theme == 'none':
                    title_text = f"Note accessed: {note_title}"
                    content_text = f"{u_name} viewed your note"
                else:
                    title_text = f"{theme_label} surprise unlocked"
                    content_text = f"{u_name} opened your {theme_label} surprise note"
                
                post_data = {
                    '_id': str(post['_id']),
                    'activity_type': 'surprise_unlocked',
                    'has_unread': is_unread,
                    'share_id': post.get('share_id'),
                    'unlocked_by_name': u_name,
                    'surprise_theme': theme,
                    'theme_label': theme_label,
                    'unlocked_at': activity_time.isoformat() if activity_time else None,
                    'latest_comment_at': activity_time.isoformat() if activity_time else None,
                    'title': title_text,
                    'url': url_for('sharing.view_shared_note', share_id=post.get('share_id')) if post.get('share_id') else '#',
                    'content': content_text,
                    'author': u_name,
                    'slug': '',
                    'author_id': str(u_id) if u_id else '',
                    'timestamp': activity_time.strftime('%b %d, %Y') if activity_time else '',
                    'image_url': None,
                    'image_urls': [],
                    'video_url': None,
                    'comment_count': 0,
                    'likes_count': 0,
                    'share_count': 0,
                    'reactions': {}
                }
                result_posts.append(post_data)
                continue
            # Determine unread status
            activity_time = post.get('latest_activity')
            if activity_time and activity_time.tzinfo is None:
                activity_time = activity_time.replace(tzinfo=datetime.timezone.utc)

            # Determine the threshold time for this specific post
            # Threshold is the LATER of: global mark-all-read OR this specific post's last view by user
            post_last_viewed = user_view_map.get(post['_id'])
            
            # Legacy fallback: for own posts, check the old field if new one doesn't exist yet
            if not post_last_viewed and str(post.get('author_id')) == current_user.id:
                post_last_viewed = post.get('author_last_viewed')

            if post_last_viewed and post_last_viewed.tzinfo is None:
                post_last_viewed = post_last_viewed.replace(tzinfo=datetime.timezone.utc)

            threshold = last_check
            if post_last_viewed:
                threshold = max(last_check, post_last_viewed)

            # It's unread if the activity is newer than the threshold
            is_unread = False
            post_unread_count = 0
            
            # For own posts, we have the list of comments from the aggregation
            post_comments = post.get('post_comments', [])
            if post_comments:
                for c in post_comments:
                    c_time = c.get('created_at')
                    if c_time:
                        if c_time.tzinfo is None:
                            c_time = c_time.replace(tzinfo=datetime.timezone.utc)
                        if c_time > threshold:
                            is_unread = True
                            post_unread_count += 1
            else:
                # For replies (or posts without post_comments data), fallback to simple activity_time check
                if activity_time and activity_time > threshold:
                    is_unread = True
                    # In this case we just count it as 1 unread activity for now
                    post_unread_count = 1
            
            unread_count += post_unread_count

            if count_only:
                continue

            post_data = {
                '_id': str(post['_id']),
                'title': post.get('title', ''),
                'slug': post.get('slug', ''),
                'url': url_for('blog.view_post', slug=post.get('slug', '')),
                'content': (post.get('content', '')[:100] + '...') if len(post.get('content', '')) > 100 else post.get('content', ''),
                'author': post.get('author', ''), # This is the POST author
                'author_id': str(post.get('author_id', '')),
                'timestamp': post.get('timestamp').strftime('%b %d, %Y') if post.get('timestamp') else '',
                'image_url': post.get('image_url'),
                'image_urls': post.get('image_urls', []),
                'video_url': post.get('video_url'),
                'comment_count': post.get('comment_count', 0), # Total comments on post
                'likes_count': post.get('likes_count', 0),
                'share_count': post.get('share_count', 0),
                'has_unread': is_unread,
                'activity_type': post.get('activity_type', 'comment'),
                'latest_comment_at': post.get('latest_activity').isoformat() if post.get('latest_activity') else None,
                'reactions': post.get('reactions', {})
            }
            result_posts.append(post_data)

        if count_only:
            response = jsonify({
                'unread_count': unread_count,
                'last_checked': last_check.isoformat()
            })
        else:
            response = jsonify({
                'posts': result_posts,
                'unread_count': unread_count,
                'last_checked': last_check.isoformat()
            })
        # Add headers to prevent caching
        response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
        return response

    except Exception as e:
        current_app.logger.error(f"Error in get_my_commented_posts_json: {e}", exc_info=True)
        return jsonify({'error': 'Could not retrieve posts'}), 500


@bp.route('/api/posts/mark-all-read', methods=['POST'])
@login_required
def mark_all_comments_read():
    """
    Updates the current user's last_activity_check timestamp to now.
    This effectively marks all current activity as read.
    """
    import main as m
    try:
        user_id = ObjectId(current_user.id)
        now = datetime.datetime.now(datetime.timezone.utc)

        # Start with current time as the marker
        leap_marker = now

        # 1. Check for latest relevant comments on user's own posts
        user_posts = list(m.posts_conf.find({'author_id': user_id}, {'slug': 1}))
        user_post_slugs = [p['slug'] for p in user_posts]

        if user_post_slugs:
            latest_comment = m.comments_conf.find_one(
                {'post_slug': {'$in': user_post_slugs}, 'author_id': {'$ne': user_id}, 'is_deleted': {'$ne': True}},
                projection={'created_at': 1},
                sort=[('created_at', -1)]
            )
            if latest_comment and latest_comment.get('created_at'):
                lc_time = latest_comment['created_at']
                if lc_time.tzinfo is None: lc_time = lc_time.replace(tzinfo=datetime.timezone.utc)
                if lc_time > leap_marker:
                    leap_marker = lc_time

        # 2. Check for latest replies to user's comments
        my_comments = list(m.comments_conf.find({'author_id': user_id}, {'_id': 1}))
        my_comment_ids = [c['_id'] for c in my_comments]

        if my_comment_ids:
            latest_reply = m.comments_conf.find_one(
                {'parent_id': {'$in': my_comment_ids}, 'author_id': {'$ne': user_id}, 'is_deleted': {'$ne': True}},
                projection={'created_at': 1},
                sort=[('created_at', -1)]
            )
            if latest_reply and latest_reply.get('created_at'):
                lr_time = latest_reply['created_at']
                if lr_time.tzinfo is None: lr_time = lr_time.replace(tzinfo=datetime.timezone.utc)
                if lr_time > leap_marker:
                    leap_marker = lr_time

        # Update the user's marker
        # Add a 1ms offset to ensure we definitely mark the 'latest' as read
        # MongoDB stores dates with millisecond precision
        m.users_conf.update_one(
            {'_id': user_id},
            {'$set': {'last_activity_check': leap_marker + datetime.timedelta(milliseconds=1)}}
        )
        # Invalidate user loader cache so changes take effect immediately
        cache_key = f"user:{current_user.id}"
        m.user_loader_cache.pop(cache_key, None)
        return jsonify({'success': True})
    except Exception as e:
        current_app.logger.error(f"Error in mark_all_comments_read: {e}", exc_info=True)
        return jsonify({'error': str(e)}), 500


@bp.route('/api/posts/related')
def get_related_posts_json():
    import main as m
    post_id = request.args.get('post_id')
    slug = request.args.get('slug')
    if not post_id and not slug:
        return jsonify([]), 200
    obj_id = m.safe_object_id(post_id)
    post = m.posts_conf.find_one({'_id': obj_id} if obj_id else {'slug': slug})
    if not post:
        return jsonify({'error': 'Post not found'}), 404
    tags = post.get('tags', [])
    if tags:
        related_filter = m.get_public_posts_filter({'tags': {'$in': tags}, '_id': {'$ne': post['_id']}})
        related = list(m.posts_conf.find(related_filter).sort('timestamp', -1).limit(4))
    else:
        related_filter = m.get_public_posts_filter({'_id': {'$ne': post['_id']}})
        related = list(m.posts_conf.find(related_filter).sort('timestamp', -1).limit(4))
    with current_app.app_context():
        related = m.prepare_posts(related)
    return jsonify(related)


@bp.route('/api/posts/<post_id>/status')
def get_post_status(post_id):
    import main as m
    from bson import errors
    try:
        post = m.posts_conf.find_one({'_id': ObjectId(post_id)}, {'status': 1})
    except errors.InvalidId:
        return jsonify({'error': 'Invalid post ID'}), 400
    if not post:
        return jsonify({'error': 'Post not found'}), 404
    return jsonify({'status': post.get('status', 'unknown')})


@bp.route('/api/posts/<post_id>/report', methods=['POST'])
@login_required
@limits(calls=10, period=60)
def api_report_post(post_id):
    """Submit a user report against a blog post for violations."""
    import main as m
    post_obj_id = m.safe_object_id(post_id)
    if not post_obj_id:
        return jsonify({'error': 'Invalid post ID'}), 400

    post = m.posts_conf.find_one({'_id': post_obj_id})
    if not post:
        return jsonify({'error': 'Post not found'}), 404

    # Cannot report own post
    if str(post.get('author_id')) == str(current_user.id):
        return jsonify({'error': 'You cannot report your own post'}), 400

    # One report per user per post (any status) — prevents re-report spam / DoS.
    existing_any = m.post_reports_conf.find_one({
        'post_id': post_obj_id,
        'reporter_id': ObjectId(current_user.id),
    })
    if existing_any:
        return jsonify({'error': 'You have already reported this post'}), 409

    data = request.get_json(silent=True) or request.form or {}
    reason = data.get('reason', '').strip()
    details = data.get('details', '').strip()

    valid_reasons = ['spam', 'harassment', 'hate_speech', 'inappropriate', 'misinformation', 'other']
    if not reason or reason not in valid_reasons:
        return jsonify({'error': f'Valid reason is required. Options: {", ".join(valid_reasons)}'}), 400

    now_utc = datetime.datetime.now(datetime.timezone.utc)
    report = {
        'post_id': post_obj_id,
        'post_slug': post.get('slug'),
        'post_title': post.get('title'),
        'post_author': post.get('author'),
        'reporter_id': ObjectId(current_user.id),
        'reporter_username': current_user.username,
        'reason': reason,
        'details': details[:500] if details else '',
        'status': 'pending',
        'created_at': now_utc,
    }
    try:
        m.post_reports_conf.insert_one(report)
    except Exception as e:
        # Race: concurrent insert of same (post_id, reporter_id) — treat as already reported.
        if 'duplicate' in str(e).lower():
            return jsonify({'error': 'You have already reported this post'}), 409
        raise

    # Increment report count — suppression only after threshold (quarantine model).
    REPORT_THRESHOLD = 3
    m.posts_conf.update_one(
        {'_id': post_obj_id},
        {
            '$inc': {'report_count': 1},
            '$set': {
                'is_reported': True,
                'last_reported_at': now_utc,
            },
            '$addToSet': {'reported_by': ObjectId(current_user.id)}
        }
    )
    # Fetch updated count to decide on quarantine/suppression.
    updated_post = m.posts_conf.find_one({'_id': post_obj_id}, {'report_count': 1, 'is_suppressed': 1, 'moderation_status': 1})
    updated_count = int(updated_post.get('report_count', 0) or 0) if updated_post else 1
    should_suppress = updated_count >= REPORT_THRESHOLD
    if should_suppress:
        m.posts_conf.update_one(
            {'_id': post_obj_id},
            {'$set': {'moderation_status': 'flagged', 'is_suppressed': True}}
        )
        # Remove from Typesense if indexed
        try:
            if m._t.ts_posts:
                m._t._ts_delete_document('posts', str(post_obj_id))
        except Exception:
            pass
        # Invalidate feed cache
        try:
            if m.blog_feed_cache:
                m.blog_feed_cache.clear()
        except Exception:
            pass
        user_msg = 'Report submitted. Post has been quarantined pending admin review due to multiple reports.'
    else:
        # Still flagged for admin review queue but not yet suppressed — visible but queued.
        m.posts_conf.update_one(
            {'_id': post_obj_id},
            {'$set': {'moderation_status': 'flagged'}}
        )
        user_msg = 'Report submitted. Thank you — an admin will review it.'

    # Notify admin via ntfy
    try:
        ntfy_msg = f"Post '{post.get('title')}' reported by {current_user.username} for: {reason} ({updated_count}/{REPORT_THRESHOLD})"
        m.send_ntfy_notification.queue(ntfy_msg, "Post Reported", "warning")
    except Exception:
        try:
            m.executor.submit(m.send_ntfy_notification, f"Post '{post.get('title')}' reported by {current_user.username} for: {reason} ({updated_count}/{REPORT_THRESHOLD})", "Post Reported", "warning")
        except Exception:
            pass

    if request.is_json or request.headers.get('X-Requested-With') == 'XMLHttpRequest' or request.headers.get('Accept') == 'application/json':
        return jsonify({'success': True, 'message': user_msg, 'quarantined': should_suppress, 'report_count': updated_count})

    flash(user_msg, 'success' if should_suppress else 'info')
    return redirect(url_for('blog.blog'))


@bp.route("/post", methods=['POST', 'GET'])
@login_required
@limits(calls=10, period=60)
def post():
    import main as m
    import secrets
    import redis
    import urllib.request
    from werkzeug.utils import secure_filename
    
    if request.method == "POST":
        if getattr(current_user, 'is_guest', False):
            flash("Publishing to the community blog is disabled in Tour Mode. Sign up to publish your posts!", "warning")
            return redirect(url_for('pages.create_post'))

        title = m.bleach.clean(request.form.get("title") or '', tags=[], strip=True).strip()
        content = request.form.get("content", '') or ''
        content = m.bleach.clean(content, tags=[], strip=True)
        tags = request.form.getlist("tags")
        images_files = request.files.getlist('images') if request.files else []
        image_alts = request.form.getlist('image_alts') if request.form else []
        video_file = request.files.get('video')

        temp_image_paths = []
        temp_video_path = None

        has_media = any(f and f.filename for f in images_files) or (video_file and video_file.filename)
        if title and (content or has_media):
            base_slug = m.slugify(title)
            if not base_slug:
                base_slug = f"post-{secrets.token_hex(6)}"
            slug = base_slug
            counter = 1
            while m.posts_conf.find_one({'slug': slug}):
                slug = f"{base_slug}-{counter}"
                counter += 1

            # Save files temporarily for background processing
            for img_file in images_files:
                if img_file and img_file.filename and '.' in img_file.filename and img_file.filename.rsplit('.', 1)[1].lower() in m.ALLOWED_IMAGE_EXTENSIONS:
                    try:
                        img_file.stream.seek(0, os.SEEK_END)
                        img_size = img_file.stream.tell()
                        img_file.stream.seek(0)
                        if img_size > m.MAX_IMAGE_SIZE:
                            continue  # Skip images exceeding 5 MB
                    except Exception:
                        pass
                    filename = secure_filename(f"{secrets.token_hex(8)}-{img_file.filename}")
                    path = os.path.join(current_app.config['TEMP_UPLOAD_FOLDER'], filename)
                    img_file.save(path)
                    temp_image_paths.append(path)

            if video_file and video_file.filename and '.' in video_file.filename and video_file.filename.rsplit('.', 1)[1].lower() in m.ALLOWED_VIDEO_EXTENSIONS:
                try:
                    stream = video_file.stream
                    stream.seek(0, os.SEEK_END)
                    size = stream.tell()
                    stream.seek(0)
                    if size <= m.MAX_VIDEO_SIZE:
                        filename = secure_filename(f"{secrets.token_hex(8)}-{video_file.filename}")
                        path = os.path.join(current_app.config['TEMP_UPLOAD_FOLDER'], filename)
                        video_file.save(path)
                        temp_video_path = path
                except Exception:
                    pass

            normalized_alts = []
            for i in range(len(images_files)):
                try:
                    alt = image_alts[i].strip()
                except Exception:
                    alt = ''
                if not alt:
                    alt = f"{title} image {i+1}"
                normalized_alts.append(alt)

            new_post_data = {
                'author_id': ObjectId(current_user.id),
                'slug': slug,
                'title': title,
                'content': content,
                'tags': [t.strip().lower() for t in tags if t.strip()],
                'author': current_user.username,
                'status': 'processing_media' if temp_image_paths or temp_video_path else 'published',
                'view_count': 0,
                'timestamp': datetime.datetime.now(datetime.timezone.utc),
                'image_alts': normalized_alts,
            }
            result = m.posts_conf.insert_one(new_post_data)
            post_id_str = str(result.inserted_id)

            # New post should surface immediately in trending/for_you feeds
            try:
                if m.blog_feed_cache:
                    m.blog_feed_cache.clear()
            except Exception:
                pass

            # Enqueue media processing
            if temp_image_paths or temp_video_path:
                try:
                    m.process_post_media.queue(post_id_str, temp_image_paths, temp_video_path)
                    current_app.logger.info(f"Enqueued media processing job for post {post_id_str}")
                except redis.exceptions.ConnectionError as e:
                    current_app.logger.warning(f"Redis connection failed. Falling back to thread for media processing. Error: {e}")
                    with current_app.app_context():
                        m.executor.submit(m.process_post_media, post_id_str, temp_image_paths, temp_video_path)
                except Exception as e:
                    current_app.logger.error(f"Failed to process media for post {post_id_str}: {e}")
                    m.posts_conf.delete_one({'_id': ObjectId(post_id_str)})
                    flash("Could not create post due to a server issue. Please try again.", "danger")
                    return redirect(url_for("blog.blog"))
            else:
                try:
                    m.send_new_post_notifications.queue(post_id_str)
                    current_app.logger.info(f"Enqueued notification job for post {post_id_str}")
                except redis.exceptions.ConnectionError as e:
                    current_app.logger.warning(f"Redis connection failed. Falling back to thread for notifications. Error: {e}")
                    with current_app.app_context():
                        m.executor.submit(m.send_new_post_notifications, post_id_str)
                except Exception as e:
                    current_app.logger.error(f"Failed to enqueue notification job for post {post_id_str}: {e}")
                
                try:
                    if m._t.ts_posts:
                        m.index_post_to_typesense(post_id_str)
                except Exception as e:
                    current_app.logger.debug(f"Typesense index skipped for {post_id_str}: {e}")

            # Send ntfy notification
            try:
                ntfy_message = f"\"{title}\" by {current_user.username}"
                m.send_ntfy_notification.queue(ntfy_message, "New Post Created", "tada")
            except redis.exceptions.ConnectionError as e:
                current_app.logger.warning(f"Redis connection failed. Falling back to thread for ntfy notification. Error: {e}")
                with current_app.app_context():
                    m.executor.submit(m.send_ntfy_notification, ntfy_message, "New Post Created", "tada")
            except Exception as e:
                current_app.logger.error(f"Failed to enqueue ntfy notification for new post: {e}")

            # Send web push notifications
            try:
                m.send_push_notifications_for_new_post.queue(post_id_str)
                current_app.logger.info(f"Enqueued push notification job for post {post_id_str}")
            except redis.exceptions.ConnectionError as e:
                current_app.logger.warning(f"Redis connection failed. Falling back to thread for push notifications. Error: {e}")
                with current_app.app_context():
                    m.executor.submit(m.send_push_notifications_for_new_post, post_id_str)
            except Exception as e:
                current_app.logger.error(f"Failed to enqueue push notification for new post: {e}")

            # Clear sitemap cache
            try:
                if m.redis_cache:
                    m.redis_cache.delete('sitemap_index_xml')
                import requests
                ping_url = 'https://www.google.com/ping?sitemap=https://echowithin.xyz/sitemap_index.xml'
                requests.get(ping_url, timeout=5)
            except Exception as e:
                current_app.logger.debug(f"Sitemap ping failed (non-critical): {e}")

            flash("Post created successfully!", "success")
        else:
            flash("Title is required. Content is also required unless you attach media.", "danger")
    return redirect(url_for("blog.blog"))


@bp.route('/uploads/<filename>')
def uploaded_file(filename):
    import main as m
    return send_from_directory(m.UPLOAD_FOLDER, filename)


@bp.route('/uploads_enc/<filename>')
def encrypted_uploaded_file(filename):
    """Serve an encrypt-at-rest local media fallback.

    Files stored via this route are written as Fernet ciphertext on disk and
    decrypted on read. If the file is not a valid ciphertext (legacy plaintext
    fallback), it is served as-is so older uploads keep working.
    """
    import main as m
    from flask import send_file
    import io
    try:
        full_path = os.path.join(m.UPLOAD_FOLDER, filename)
        if not os.path.isfile(full_path):
            return '', 404
        with open(full_path, 'rb') as f:
            raw = f.read()
        try:
            plain = m.decrypt_media_bytes(raw)
            mime = 'application/octet-stream'
            base, ext = os.path.splitext(filename)
            ext = ext.lower()
            if ext in ('.jpg', '.jpeg'):
                mime = 'image/jpeg'
            elif ext == '.png':
                mime = 'image/png'
            elif ext == '.gif':
                mime = 'image/gif'
            elif ext == '.webp':
                mime = 'image/webp'

            etag = f'"{hashlib.md5(filename.encode("utf-8"), usedforsecurity=False).hexdigest()}"'
            if request.headers.get('If-None-Match') == etag:
                return Response(status=304)

            resp = send_file(io.BytesIO(plain), mimetype=mime, max_age=86400)
            resp.headers['Cache-Control'] = 'private, max-age=86400, stale-while-revalidate=604800'
            resp.headers['ETag'] = etag
            return resp
        except Exception:
            # Not ciphertext -> legacy plaintext file, serve directly.
            return send_from_directory(m.UPLOAD_FOLDER, filename)
    except Exception as e:
        current_app.logger.error(f"Encrypted upload serve error: {e}")
        return '', 404


@bp.route('/post/<slug>')
def view_post(slug):
    import main as m
    import markdown
    import bleach
    post = m.posts_conf.find_one({'slug': slug})
    if not post:
        flash("Post not found.", "danger")
        return redirect(url_for('blog.blog'))

    # Check suppression / moderation status
    is_suppressed = (
        post.get('is_suppressed', False)
        or post.get('moderation_status') in ['flagged', 'ai_flagged', 'banned', 'deleted']
        or (post.get('image_status') == 'removed_nsfw' and not post.get('is_approved'))
    )
    under_moderation = False
    if is_suppressed:
        # Check permissions: only author or admin can view
        can_view = current_user.is_authenticated and (
            getattr(current_user, 'is_admin', False) or str(post.get('author_id')) == str(current_user.id)
        )
        if not can_view:
            flash("This post is currently under moderation review.", "warning")
            return redirect(url_for('blog.blog'))
        under_moderation = True

    # If current user is the author, update author_last_viewed
    if current_user.is_authenticated:
        try:
            now_utc = datetime.datetime.now(datetime.timezone.utc)
            # Update author-specific marker if they are the author
            if str(post.get('author_id')) == current_user.id:
                m.posts_conf.update_one(
                    {'_id': post['_id']},
                    {'$set': {'author_last_viewed': now_utc}}
                )
        except Exception as e:
            current_app.app_context().logger.error(f"Failed to update view tracking for post {slug}: {e}")

    # Convert post content from Markdown to HTML, then strip dangerous tags
    BLOG_ALLOWED_TAGS = ['p', 'br', 'strong', 'em', 'a', 'code', 'pre', 'blockquote',
                         'ul', 'ol', 'li', 'h1', 'h2', 'h3', 'h4', 'img', 'hr']
    BLOG_ALLOWED_ATTRS = {'a': ['href', 'title', 'rel', 'target'],
                          'img': ['src', 'alt', 'title']}
    post_html = markdown.markdown(post.get('content', ''), extensions=['fenced_code', 'nl2br'])
    post_html = bleach.clean(post_html, tags=BLOG_ALLOWED_TAGS, attributes=BLOG_ALLOWED_ATTRS)
    post_html = bleach.linkify(post_html, callbacks=[m._linkify_target_blank], parse_email=True)
    post['content'] = post_html

    # --- Fetch Related Posts (disabled) ---
    related_posts = []

    # Add comment count and fetch recent comments
    try:
        comment_count = _safe_count(m.comments_conf, {'post_slug': slug, 'is_deleted': False})
        comment_page = 1
        per_page = 10
        comments = list(m.comments_conf.find({'post_slug': slug, 'is_deleted': False}).sort('created_at', 1).skip((comment_page-1)*per_page).limit(per_page))
        for c in comments:
            raw = c.get('content') or ''
            c['content_html'] = m.markdown_filter(raw) if raw else ''
        reply_counts = {}
        try:
            pipeline = [
                {'$match': {'post_slug': slug, 'is_deleted': False, 'parent_id': {'$ne': None}}},
                {'$group': {'_id': '$parent_id', 'count': {'$sum': 1}}}
            ]
            agg = list(m.comments_conf.aggregate(pipeline))
            for doc in agg:
                reply_counts[str(doc['_id'])] = doc.get('count', 0)
        except Exception as e:
            current_app.logger.debug(f"Failed to compute reply counts for post {slug}: {e}")

        # Ensure that all parent comments are present so replies can be correctly nested in the UI
        try:
            processed_comment_ids = set(str(c['_id']) for c in comments)
            while True:
                parents_to_fetch = []
                for c in comments:
                    parent_id = c.get('parent_id')
                    if parent_id and str(parent_id) not in processed_comment_ids:
                        parents_to_fetch.append(parent_id)
                
                if not parents_to_fetch:
                    break
                
                new_parents = list(m.comments_conf.find({'_id': {'$in': parents_to_fetch}}))
                if not new_parents:
                    break
                    
                for p in new_parents:
                    p_id_str = str(p['_id'])
                    if p_id_str not in processed_comment_ids:
                        comments.append(p)
                        processed_comment_ids.add(p_id_str)
                
                comments.sort(key=lambda x: x.get('created_at') or datetime.datetime.min)
        except Exception as e:
            current_app.logger.debug(f"Failed to fetch recursive parent comments for post {slug}: {e}")
        has_more = comment_count > comment_page * per_page
    except Exception as e:
        current_app.logger.error(f"Failed to load comments for post {slug}: {e}")
        comment_count = 0
        comments = []
        comment_page = 1
        per_page = 10
        has_more = False

    page_title = post.get('title', 'View Post')
    raw_content_doc = m.posts_conf.find_one({'slug': slug}, {'content': 1})
    raw_text = raw_content_doc.get('content', '') if raw_content_doc else ''
    
    clean_text = re.sub(r'[#*_`\[\]()>~]', '', raw_text)
    clean_text = clean_text.replace('\n', ' ').replace('\r', ' ')
    clean_text = re.sub(r'\s+', ' ', clean_text).strip()
    clean_text = m.clean_xml_text(clean_text)
    
    page_description = (clean_text[:155] + '...') if len(clean_text) > 155 else clean_text

    is_saved = False
    if current_user.is_authenticated:
        u = m.users_conf.find_one({'_id': ObjectId(current_user.id)}, {'saved_posts': 1})
        if u and post['_id'] in u.get('saved_posts', []):
            is_saved = True

        if str(post.get('author_id')) == current_user.id:
            try:
                now = datetime.datetime.now(datetime.timezone.utc)
                latest_p_comment = m.comments_conf.find_one(
                    {'post_slug': slug, 'author_id': {'$ne': ObjectId(current_user.id)}, 'is_deleted': {'$ne': True}},
                    projection={'created_at': 1},
                    sort=[('created_at', -1)]
                )

                view_marker = now
                if latest_p_comment and latest_p_comment.get('created_at'):
                    lp_time = latest_p_comment['created_at']
                    if lp_time.tzinfo is None: lp_time = lp_time.replace(tzinfo=datetime.timezone.utc)
                    if lp_time > view_marker:
                        view_marker = lp_time

                m.posts_conf.update_one(
                    {'_id': post['_id']},
                    {'$set': {'author_last_viewed': view_marker}}
                )
            except Exception as e:
                current_app.logger.debug(f"Failed to update author_last_viewed for post {slug}: {e}")

    # Prepare SEO meta fields
    meta_url = url_for('blog.view_post', slug=slug, _external=True)
    meta_image = None
    if post.get('image_urls'):
        meta_image = post.get('image_urls')[0]
    elif post.get('image_url'):
        meta_image = post.get('image_url')
    elif post.get('video_url'):
        video_url = post['video_url']
        if 'res.cloudinary.com' in video_url:
            thumb_url = video_url.rsplit('.', 1)[0] + '.jpg'
            thumb_url = thumb_url.replace('/video/upload/', '/video/upload/so_0,w_1200,h_630,c_fill/')
            meta_image = thumb_url
        else:
            meta_image = url_for('static', filename='logo-512.png', _external=True)
    else:
        meta_image = url_for('static', filename='logo-512.png', _external=True)

    # JSON-LD structured data for the post
    try:
        jsonld_article = {
            "@context": "https://schema.org",
            "@type": "BlogPosting",
            "mainEntityOfPage": {
                "@type": "WebPage",
                "@id": meta_url
            },
            "headline": post.get('title', '')[:110],
            "image": [meta_image] if meta_image else [],
            "author": {
                "@type": "Person",
                "name": post.get('author')
            },
            "publisher": {
                "@type": "Organization",
                "name": "EchoWithin",
                "logo": {
                    "@type": "ImageObject",
                    "url": url_for('static', filename='logo.png', _external=True)
                }
            },
            "datePublished": post.get('timestamp').isoformat() if post.get('timestamp') else None,
            "dateModified": (post.get('edited_at') or post.get('timestamp', '')).isoformat() if (post.get('edited_at') or post.get('timestamp')) else None,
            "url": meta_url,
            "description": page_description
        }
        jsonld_breadcrumb = {
            "@context": "https://schema.org",
            "@type": "BreadcrumbList",
            "itemListElement": [
                {
                    "@type": "ListItem",
                    "position": 1,
                    "name": "Blog",
                    "item": url_for('blog.blog', _external=True)
                },
                {
                    "@type": "ListItem",
                    "position": 2,
                    "name": post.get('title', '')[:60]
                }
            ]
        }

        # Build combined JSON-LD graph safely escaped for HTML script context
        jsonld_graph = [jsonld_article, jsonld_breadcrumb]
        if post.get('video_url'):
            video_url = post['video_url']
            jsonld_video = {
                "@context": "https://schema.org",
                "@type": "VideoObject",
                "name": post.get('title', 'Video'),
                "description": page_description,
                "contentUrl": video_url,
                "uploadDate": post.get('timestamp').isoformat() if post.get('timestamp') else None,
                "thumbnailUrl": meta_image or url_for('static', filename='logo-512.png', _external=True)
            }
            jsonld_article["video"] = jsonld_video
            jsonld_graph.append(jsonld_video)

        jsonld_root = {
            "@context": "https://schema.org",
            "@graph": jsonld_graph
        }
        jsonld_str = json.dumps(jsonld_root).replace('<', '\\u003c').replace('>', '\\u003e').replace('&', '\\u0026')
    except Exception:
        jsonld_str = ''

    return render_template('view_post.html', post=post, comments=comments, comment_count=comment_count, comment_page=comment_page, per_page=per_page, has_more=has_more, active_page='blog', title=page_title, description=page_description, reply_counts=reply_counts, meta_image=meta_image, meta_url=meta_url, meta_jsonld=jsonld_str, related_posts=related_posts, is_saved=is_saved, under_moderation=under_moderation, enable_mathjax=True)


@bp.route('/api/posts/<post_id>/view', methods=['POST'])
@limits(calls=120, period=60)
def api_record_post_view(post_id):
    import main as m
    try:
        if current_user.is_authenticated:
            user_identifier = str(current_user.id)
        else:
            visitor_id = request.headers.get('X-Visitor-ID') or request.cookies.get('echowithin_visitor_id')
            if visitor_id:
                user_identifier = f"visitor:{visitor_id}"
            else:
                # Privacy: do not store raw IP addresses in logs. Hash the IP so
                # per-visitor dedup still works without persisting PII.
                import hashlib
                ip_hash = hashlib.sha256((get_client_ip() or '').encode('utf-8')).hexdigest()[:16]
                user_identifier = f"iphash:{ip_hash}"

        view_record = m.logs_conf.find_one({
            'type': 'post_view',
            'post_id': ObjectId(post_id),
            'user_identifier': user_identifier,
        })

        if not view_record:
            m.logs_conf.insert_one({
                'type': 'post_view',
                'post_id': ObjectId(post_id),
                'user_identifier': user_identifier,
                'timestamp': datetime.datetime.now(datetime.timezone.utc)
            })
            m.posts_conf.update_one({'_id': ObjectId(post_id)}, {'$inc': {'view_count': 1}})

        if current_user.is_authenticated:
            try:
                m.user_post_views_conf.update_one(
                    {'user_id': ObjectId(current_user.id), 'post_id': ObjectId(post_id)},
                    {'$set': {'last_viewed': datetime.datetime.now(datetime.timezone.utc)}},
                    upsert=True
                )
            except Exception as ev:
                current_app.logger.error(f"Failed to update per-user view for post {post_id}: {ev}")

        post = m.posts_conf.find_one({'_id': ObjectId(post_id)}, {'view_count': 1})
        view_count = post.get('view_count', 0) if post else 0
        return jsonify({'success': True, 'view_count': view_count})
    except Exception as e:
        current_app.logger.error(f"Failed to record view for post {post_id}: {e}")
        return jsonify({'success': False, 'error': 'Failed to record view'}), 500


@bp.route('/api/posts/<slug>/comments', methods=['GET', 'POST'])
@limits(calls=20, period=60)
def api_post_comments(slug):
    import main as m
    import redis
    if request.method == 'GET':
        try:
            # Pagination support
            page = int(request.args.get('page', 1))
            per_page = int(request.args.get('per_page', 10))
            if per_page <= 0: per_page = 10
            if page <= 0: page = 1

            total = _safe_count(m.comments_conf, {'post_slug': slug, 'is_deleted': False})
            cursor = m.comments_conf.find({'post_slug': slug, 'is_deleted': False}).sort('created_at', 1).skip((page-1)*per_page).limit(per_page)
            comments_list = list(cursor)
            
            # Recursive parent fetching for API to ensure consistency
            processed_comment_ids = set(str(c['_id']) for c in comments_list)
            while True:
                parents_to_fetch = []
                for c in comments_list:
                    parent_id = c.get('parent_id')
                    if parent_id and str(parent_id) not in processed_comment_ids:
                        parents_to_fetch.append(parent_id)
                if not parents_to_fetch:
                    break
                new_parents = list(m.comments_conf.find({'_id': {'$in': parents_to_fetch}}))
                if not new_parents:
                    break
                for p in new_parents:
                    p_id_str = str(p['_id'])
                    if p_id_str not in processed_comment_ids:
                        comments_list.append(p)
                        processed_comment_ids.add(p_id_str)
                comments_list.sort(key=lambda x: x.get('created_at') or datetime.datetime.min)

            # Compute reply counts for the serialized set
            all_ids = [c['_id'] for c in comments_list]
            reply_pipeline = [
                {'$match': {'parent_id': {'$in': all_ids}, 'is_deleted': False}},
                {'$group': {'_id': '$parent_id', 'count': {'$sum': 1}}}
            ]
            reply_agg = list(m.comments_conf.aggregate(reply_pipeline))
            r_counts = {str(doc['_id']): doc['count'] for doc in reply_agg}

            comments = [ m._serialize_comment(c, r_counts, getattr(current_user, 'id', None)) for c in comments_list ]
            has_more = total > page * per_page
            return jsonify({'comments': comments, 'total': total, 'page': page, 'per_page': per_page, 'has_more': has_more})
        except Exception as e:
            current_app.logger.error(f"Failed to list comments for {slug}: {e}")
            return jsonify({'error': 'Could not retrieve comments'}), 500

    # POST -> create new comment
    if not current_user.is_authenticated:
        return jsonify({'error': 'Authentication required'}), 401
    if getattr(current_user, 'is_guest', False):
        return jsonify({'error': 'Guest users in tour mode cannot post comments on the public blog.'}), 403

    content = request.form.get('content') or (request.json and request.json.get('content'))
    parent_id_str = request.form.get('parent_id') or (request.json and request.json.get('parent_id'))
    if not content or not content.strip():
        return jsonify({'error': 'Empty comment'}), 400

    comment = {
        'post_slug': slug,
        'post_id': None,
        'author_id': ObjectId(current_user.id),
        'author_username': current_user.username,
        'content': content.strip(),
        'created_at': datetime.datetime.now(datetime.timezone.utc),
        'is_deleted': False,
        'parent_id': None,
    }
    # Fill in parent_id if provided
    if parent_id_str:
        try:
            comment['parent_id'] = ObjectId(parent_id_str)
        except Exception:
            comment['parent_id'] = None

    # Fill post_id for easier querying
    try:
        p = m.posts_conf.find_one({'slug': slug}, {'_id': 1})
        if p:
            comment['post_id'] = p.get('_id')
    except Exception:
        pass
    try:
        res = m.comments_conf.insert_one(comment)
        comment['_id'] = res.inserted_id
        comment_id_str = str(res.inserted_id)

        # Invalidate cached comment counts so lists update immediately
        try:
            m.comment_count_cache.clear()
        except Exception:
            pass

        # Keep the stored counter and feed pool in sync with ranking signals
        try:
            m.posts_conf.update_one({'slug': slug}, {'$inc': {'comment_count': 1}})
        except Exception:
            pass
        try:
            m.blog_feed_cache.clear()
        except Exception:
            pass

        # Invalidate post author's badge cache so their unread count updates
        try:
            post_doc = m.posts_conf.find_one({'slug': slug}, {'author_id': 1})
            if post_doc and str(post_doc.get('author_id')) != current_user.id:
                m._invalidate_badge_cache(str(post_doc['author_id']))
            # If replying to someone else's comment, invalidate that comment author too
            if parent_id_str:
                parent_comment = m.comments_conf.find_one({'_id': ObjectId(parent_id_str)}, {'author_id': 1})
                if parent_comment and str(parent_comment.get('author_id')) != current_user.id:
                    m._invalidate_badge_cache(str(parent_comment['author_id']))
        except Exception:
            pass

        # --- Send push notification to post author ---
        try:
            from notifications import send_push_notification_for_comment
            send_push_notification_for_comment.queue(comment_id_str, slug)
            current_app.logger.debug(f"Enqueued push notification for comment {comment_id_str}")
        except redis.exceptions.ConnectionError as e:
            current_app.logger.warning(f"Redis connection failed. Falling back to thread for comment push notification. Error: {e}")
            from notifications import send_push_notification_for_comment
            with current_app.app_context():
                m.executor.submit(send_push_notification_for_comment, comment_id_str, slug)
        except Exception as e:
            current_app.logger.error(f"Failed to enqueue push notification for comment: {e}")

        return jsonify(m._serialize_comment(comment, current_user_id=getattr(current_user, 'id', None))), 201
    except Exception as e:
        current_app.logger.error(f"Failed to create comment for {slug}: {e}")
        return jsonify({'error': 'Failed to create comment'}), 500


@bp.route('/api/comments/<comment_id>', methods=['DELETE'])
@login_required
@limits(calls=20, period=60)
def api_delete_comment(comment_id):
    import main as m
    try:
        comment = m.comments_conf.find_one({'_id': ObjectId(comment_id)})
        if not comment:
            return jsonify({'error': 'Comment not found'}), 404

        # Allow deletion by author or admin
        if str(comment.get('author_id')) != current_user.id and not current_user.is_admin:
            return jsonify({'error': 'Not authorized'}), 403

        # Absolute Hard-Delete Policy: All comments and their sub-replies are purged.
        from utils import backup_before_delete
        delete_filter = {
            '$or': [
                {'_id': ObjectId(comment_id)},
                {'parent_id': ObjectId(comment_id)}
            ]
        }
        docs_to_delete = list(m.comments_conf.find(delete_filter))
        for c in docs_to_delete:
            backup_before_delete('comments', c, current_user.id)
        m.comments_conf.delete_many(delete_filter)

        # Keep the stored counter and feed pool in sync with ranking signals
        post_slug = comment.get('post_slug')
        if post_slug and docs_to_delete:
            try:
                m.posts_conf.update_one({'slug': post_slug}, {'$inc': {'comment_count': -len(docs_to_delete)}})
                m.posts_conf.update_one({'slug': post_slug, 'comment_count': {'$lt': 0}}, {'$set': {'comment_count': 0}})
            except Exception:
                pass
        try:
            m.blog_feed_cache.clear()
        except Exception:
            pass

        try:
            m.comment_count_cache.clear()
        except Exception:
            pass
        return jsonify({'status': 'deleted'})
    except Exception as e:
        current_app.logger.error(f"Failed to delete comment {comment_id}: {e}")
        return jsonify({'error': 'Failed to delete comment'}), 500


@bp.route('/api/comments/<comment_id>', methods=['PUT', 'PATCH'])
@login_required
@limits(calls=20, period=60)
def api_edit_comment(comment_id):
    """Edit a comment. Only the author or an admin may edit."""
    import main as m
    content = None
    if request.json:
        content = request.json.get('content')
    else:
        content = request.form.get('content')

    if not content or not content.strip():
        return jsonify({'error': 'Empty content'}), 400

    try:
        comment = m.comments_conf.find_one({'_id': ObjectId(comment_id)})
        if not comment:
            return jsonify({'error': 'Comment not found'}), 404

        # Permission: author or admin
        if str(comment.get('author_id')) != current_user.id and not current_user.is_admin:
            return jsonify({'error': 'Not authorized'}), 403

        m.comments_conf.update_one({'_id': ObjectId(comment_id)}, {'$set': {'content': content.strip(), 'edited_at': datetime.datetime.now(datetime.timezone.utc)}})
        updated = m.comments_conf.find_one({'_id': ObjectId(comment_id)})
        try:
            m.comment_count_cache.clear()
        except Exception:
            pass
        return jsonify(m._serialize_comment(updated, current_user_id=getattr(current_user, 'id', None)))
    except Exception as e:
        current_app.logger.error(f"Failed to edit comment {comment_id}: {e}")
        return jsonify({'error': 'Failed to edit comment'}), 500


@bp.route('/api/comments/<comment_id>/vote', methods=['POST'])
@login_required
@limits(calls=30, period=60)
def api_vote_comment(comment_id):
    """Upvote or remove an upvote from a comment."""
    import main as m
    if getattr(current_user, 'is_guest', False):
        return jsonify({'error': 'Guest users in tour mode cannot vote on comments.'}), 403
    try:
        user_id = ObjectId(current_user.id)
        comment_oid = ObjectId(comment_id)

        # Find the comment to ensure it exists
        comment = m.comments_conf.find_one({'_id': comment_oid}, {'author_id': 1, 'upvoted_by': 1})
        if not comment:
            return jsonify({'error': 'Comment not found'}), 404

        # Users cannot vote on their own comments
        if comment.get('author_id') == user_id:
            return jsonify({'error': 'You cannot vote on your own comment'}), 403

        # Check if the user has already upvoted this comment
        is_already_voted = user_id in (comment.get('upvoted_by') or [])

        if is_already_voted:
            # Remove the upvote (un-vote)
            m.comments_conf.update_one(
                {'_id': comment_oid},
                {'$pull': {'upvoted_by': user_id}, '$inc': {'upvote_count': -1}}
            )
        else:
            # Add the upvote
            m.comments_conf.update_one(
                {'_id': comment_oid},
                {'$addToSet': {'upvoted_by': user_id}, '$inc': {'upvote_count': 1}}
            )

        new_count = m.comments_conf.find_one({'_id': comment_oid}, {'upvote_count': 1}).get('upvote_count', 0)
        return jsonify({'status': 'success', 'upvote_count': new_count, 'voted': not is_already_voted})
    except Exception as e:
        current_app.logger.error(f"Failed to vote on comment {comment_id}: {e}")
        return jsonify({'error': 'Failed to process vote'}), 500


@bp.route('/edit_post/<post_id>', methods=['GET'])
@login_required
def edit_post(post_id):
    import main as m
    try:
        oid = ObjectId(post_id)
    except Exception:
        abort(404)
    post = m.posts_conf.find_one({'_id': oid})
    if not post:
        abort(404)
    if str(post.get('author_id')) != current_user.id:
        flash("You can only edit your own posts.", "danger")
        return redirect(url_for('blog.view_post', slug=post.get('slug')))
    return render_template('edit_post.html', post=post, active_page='blog', title=f"Editing: {post.get('title')} - EchoWithin", description="Edit your post.")


@bp.route('/update_post/<post_id>', methods=['POST'])
@login_required
@limits(calls=20, period=60)
def update_post(post_id):
    import main as m
    import secrets
    import redis
    try:
        oid = ObjectId(post_id)
    except Exception:
        abort(404)
    post = m.posts_conf.find_one({'_id': oid})
    if not post:
        abort(404)
    if str(post.get('author_id')) != current_user.id:
        flash("You can only edit your own posts.", "danger")
        return redirect(url_for('blog.view_post', slug=post.get('slug')))

    title = m.bleach.clean(request.form.get("title") or '', tags=[], strip=True).strip()
    content = request.form.get("content")
    tags = request.form.getlist("tags")
    images_files = request.files.getlist('images') if request.files else []
    video_file = request.files.get('video')
    
    image_url = post.get('image_url')
    image_public_id = post.get('image_public_id')
    image_urls = post.get('image_urls', [])
    image_public_ids = post.get('image_public_ids', [])
    video_url = post.get('video_url')
    video_public_id = post.get('video_public_id')
    slug = post.get('slug')
    image_status = post.get('image_status', 'none')
    video_status = post.get('video_status', 'none')

    content = content or ''
    content = m.bleach.clean(content, tags=[], strip=True)
    has_existing_media = bool(image_urls) or bool(image_url) or bool(video_url)
    has_new_media = any(f and f.filename for f in images_files) or (video_file and video_file.filename)

    if title and (content or has_existing_media or has_new_media):
        if images_files and any(f and f.filename for f in images_files):
            try:
                old_publics = []
                if isinstance(image_public_id, list):
                    old_publics = image_public_id
                elif image_public_id:
                    old_publics = [image_public_id]
                elif image_public_ids:
                    old_publics = image_public_ids
                for pid in old_publics:
                    try:
                        m.cloudinary.uploader.destroy(pid)
                    except Exception:
                        current_app.logger.debug(f"Failed to delete old Cloudinary image {pid}")

                new_urls = []
                new_publics = []
                for img_file in images_files:
                    if not img_file or not img_file.filename:
                        continue
                    if '.' not in img_file.filename:
                        continue
                    ext = img_file.filename.rsplit('.', 1)[1].lower()
                    if ext not in m.ALLOWED_IMAGE_EXTENSIONS:
                        continue
                    try:
                        img_file.stream.seek(0, os.SEEK_END)
                        img_size = img_file.stream.tell()
                        img_file.stream.seek(0)
                        if img_size > m.MAX_IMAGE_SIZE:
                            continue
                    except Exception:
                        pass
                    upload_result = m.cloudinary.uploader.upload(img_file, folder="echowithin_posts")
                    url = m.optimize_cloudinary_url(upload_result.get('secure_url'))
                    pid = upload_result.get('public_id')
                    if url:
                        new_urls.append(url)
                    if pid:
                        new_publics.append(pid)

                if new_urls:
                    image_urls = new_urls
                    image_url = new_urls[0]
                if new_publics:
                    image_public_ids = new_publics
                    image_public_id = new_publics[0]
                image_status = 'safe'
                try:
                    for url, pid in zip(new_urls, new_publics):
                        m.process_image_for_nsfw.queue(post_id, url, pid)
                except Exception as e:
                    current_app.logger.debug(f"Failed to enqueue NSFW checks for updated images: {e}")
            except Exception as e:
                try:
                    message = f"NSFW content detected in post '{post.get('title')}' by {post.get('author')}. Image has been flagged."
                    m.send_ntfy_notification.queue(message, "NSFW Content Detected", "see_no_evil")
                except redis.exceptions.ConnectionError as ntfy_e:
                    current_app.logger.warning(f"Redis connection failed. Falling back to thread for ntfy notification. Error: {ntfy_e}")
                    with current_app.app_context():
                        m.executor.submit(m.send_ntfy_notification, message, "NSFW Content Detected", "see_no_evil")
                except Exception as ntfy_e:
                    current_app.logger.error(f"Failed to enqueue ntfy notification for NSFW content: {ntfy_e}")
                current_app.logger.error(f"Cloudinary upload/delete failed during update: {e}")

        if video_file and video_file.filename != '' and '.' in video_file.filename:
            video_ext = video_file.filename.rsplit('.', 1)[1].lower()
            if video_ext not in m.ALLOWED_VIDEO_EXTENSIONS:
                flash('Unsupported video format. Allowed: mp4, webm, ogg, mov', 'danger')
                return redirect(url_for('blog.view_post', slug=slug))
            try:
                stream = video_file.stream
                stream.seek(0, os.SEEK_END)
                size = stream.tell()
                stream.seek(0)
            except Exception:
                size = None

            if size is not None and size > m.MAX_VIDEO_SIZE:
                flash('Video exceeds maximum allowed size of 50 MB.', 'danger')
                return redirect(url_for('blog.view_post', slug=slug))

            try:
                if video_public_id:
                    m.cloudinary.uploader.destroy(video_public_id, resource_type='video')
                upload_result = m.cloudinary.uploader.upload(
                    video_file,
                    resource_type='video',
                    folder='echowithin_posts',
                    eager=[{"quality": "auto", "fetch_format": "mp4"}],
                    eager_async=True
                )
                video_url = m.optimize_cloudinary_url(upload_result.get('secure_url'))
                video_public_id = upload_result.get('public_id')
                video_status = 'uploaded'
            except Exception as e:
                current_app.logger.error(f"Cloudinary video upload/delete failed during update: {e}")

        if title != post.get('title'):
            base_slug = m.slugify(title)
            if not base_slug:
                base_slug = f"post-{secrets.token_hex(6)}"
            new_slug = base_slug
            counter = 1
            while m.posts_conf.find_one({'slug': new_slug, '_id': {'$ne': post['_id']}}):
                new_slug = f"{base_slug}-{counter}"
                counter += 1
            slug = new_slug

        m.posts_conf.update_one(
            {'_id': ObjectId(post_id)},
            {'$set': {
                'title': title,
                'content': content,
                'tags': [t.strip().lower() for t in tags if t.strip()],
                'image_url': image_url,
                'image_public_id': image_public_id,
                'image_urls': image_urls,
                'image_public_ids': image_public_ids,
                'image_status': image_status,
                'video_url': video_url,
                'video_public_id': video_public_id,
                'video_status': video_status,
                'slug': slug,
                'edited_at': datetime.datetime.now(datetime.timezone.utc),
            }}
        )
        # SECURITY: don't re-index suppressed/flagged posts into Typesense fast-path.
        try:
            if m._t.ts_posts:
                fresh = m.posts_conf.find_one({'_id': ObjectId(post_id)}, {'is_suppressed': 1, 'moderation_status': 1, 'image_status': 1})
                if fresh and (fresh.get('is_suppressed') or fresh.get('moderation_status') in ('flagged', 'ai_flagged', 'banned', 'deleted') or fresh.get('image_status') == 'removed_nsfw'):
                    try:
                        m._t._ts_delete_document('posts', str(post_id))
                    except Exception:
                        pass
                else:
                    m.index_post_to_typesense(post_id)
        except Exception as e:
            current_app.logger.error(f"Failed to re-index post {post_id} after update: {e}")
        flash("Post updated successfully!", "success")
        return redirect(url_for('blog.view_post', slug=slug))
    else:
        flash("Title and content/media cannot be empty.", "danger")
    return redirect(url_for('blog.view_post', slug=slug))


@bp.route('/delete_post/<post_id>', methods=['POST'])
@login_required
@limits(calls=20, period=60)
def delete_post(post_id):
    import main as m
    post_to_delete = m.posts_conf.find_one({'_id': ObjectId(post_id)})

    if not post_to_delete or str(post_to_delete.get('author_id')) != current_user.id:
        flash("You are not authorized to delete this post.", "danger")
        return redirect(url_for('blog.blog'))

    # Delete the image from Cloudinary if it exists
    if post_to_delete.get('image_public_id'):
        m.destroy_cloudinary_media(post_to_delete['image_public_id'], resource_type='image', delivery_type='upload')

    # Support multiple images list deletion
    if post_to_delete.get('image_public_ids'):
        for pid in post_to_delete['image_public_ids']:
            m.destroy_cloudinary_media(pid, resource_type='image', delivery_type='upload')

    # Delete the video from Cloudinary if it exists
    if post_to_delete.get('video_public_id'):
        m.destroy_cloudinary_media(post_to_delete['video_public_id'], resource_type='video', delivery_type='upload')

    # Back up comments before deleting
    from utils import backup_before_delete
    for c in m.comments_conf.find({'post_slug': post_to_delete.get('slug')}):
        backup_before_delete('comments', c, current_user.id)
    m.comments_conf.delete_many({'post_slug': post_to_delete.get('slug')})
    
    # Back up post itself before deleting
    backup_before_delete('posts', post_to_delete, current_user.id)
    m.posts_conf.delete_one({'_id': ObjectId(post_id)})

    # Drop cached feed pools so the deleted post disappears immediately
    try:
        m.blog_feed_cache.clear()
    except Exception:
        pass

    flash('Post deleted successfully.', 'success')
    return redirect(url_for('blog.blog'))


@bp.route('/post/<post_id>/react', methods=['POST'])
@login_required
@limits(calls=30, period=60)
def toggle_reaction_post(post_id):
    import main as m
    if getattr(current_user, 'is_guest', False):
        return jsonify({'error': 'Guest users in tour mode cannot react to public blog posts.'}), 403
    try:
        # Support both 'reaction' and 'emoji' keys to be backward-compatible
        data = request.get_json() or {}
        reaction_type = data.get('reaction') or data.get('emoji') or 'heart'
        
        # Allowed reactions
        allowed = ['heart', 'wow', 'insightful', 'laugh', 'sad']
        if reaction_type not in allowed:
            reaction_type = 'heart'

        post_oid = ObjectId(post_id)
        post = m.posts_conf.find_one({'_id': post_oid})
        if not post:
            return jsonify({'error': 'Post not found'}), 404

        user_id = str(current_user.id)

        # Reactions are stored as a dict: { "heart": [user_id, ...], "wow": [...] }
        reactions = post.get('reactions', {})
        if not isinstance(reactions, dict):
            reactions = {}

        # Find which reaction types this user currently has
        current_user_reactions = [r for r, users in reactions.items() if user_id in users]

        is_added = False
        if reaction_type in current_user_reactions:
            # Toggle OFF: user already has this exact reaction, remove it
            m.posts_conf.update_one(
                {'_id': post_oid},
                {'$pull': {f'reactions.{reaction_type}': user_id}}
            )
            is_added = False
        else:
            # Build a single atomic update: pull from all old reactions + addToSet new one
            update_ops = {'$addToSet': {f'reactions.{reaction_type}': user_id}}
            if current_user_reactions:
                pull_ops = {f'reactions.{old}': user_id for old in current_user_reactions}
                m.posts_conf.update_one({'_id': post_oid}, {'$pull': pull_ops})
            # Add new reaction
            m.posts_conf.update_one({'_id': post_oid}, update_ops)
            is_added = True

        # Reconcile likes_count from actual reaction data
        updated_post = m.posts_conf.find_one({'_id': post_oid})
        new_reactions = updated_post.get('reactions', {})
        actual_total = sum(len(users) for users in new_reactions.values() if isinstance(users, list))
        reaction_counts = {r: len(u) for r, u in new_reactions.items() if isinstance(u, list)}

        # Sync likes_count to match reality
        if updated_post.get('likes_count') != actual_total:
            m.posts_conf.update_one({'_id': post_oid}, {'$set': {'likes_count': actual_total}})

        # Emit WebSocket event for real-time reaction update
        m.socketio.emit('post_reacted', {
            'post_id': post_id,
            'reaction_counts': reaction_counts,
            'total_count': actual_total
        })

        return jsonify({
            'success': True,
            'reaction': reaction_type if is_added else None,
            'reaction_counts': reaction_counts,
            'total_count': actual_total
        })

    except Exception as e:
        current_app.logger.error(f"Error toggling reaction for post {post_id}: {e}")
        return jsonify({'error': 'Internal error'}), 500


@bp.route('/post/<post_id>/toggle_save', methods=['POST'])
@login_required
@limits(calls=30, period=60)
def toggle_save_post(post_id):
    import main as m
    try:
        post_oid = ObjectId(post_id)
        post = m.posts_conf.find_one({'_id': post_oid})
        if not post:
            if request.is_json:
                return jsonify({'error': 'Post not found'}), 404
            flash('Post not found.', 'danger')
            return redirect(url_for('pages.home'))

        user_id = ObjectId(current_user.id)
        user = m.users_conf.find_one({'_id': user_id})
        saved_posts = user.get('saved_posts', [])

        is_saved = False
        if post_oid in saved_posts:
            m.users_conf.update_one({'_id': user_id}, {'$pull': {'saved_posts': post_oid}})
            is_saved = False
        else:
            m.users_conf.update_one({'_id': user_id}, {'$addToSet': {'saved_posts': post_oid}})
            is_saved = True

        if request.is_json:
            return jsonify({'saved': is_saved})

        flash('Post saved!' if is_saved else 'Post removed from saved.', 'success')
        return redirect(request.referrer or url_for('blog.view_post', slug=post['slug']))
    except Exception as e:
        current_app.logger.error(f"Error toggling save for post {post_id}: {e}")
        if request.is_json:
            return jsonify({'error': 'Internal error'}), 500
        flash('An error occurred.', 'danger')
        return redirect(url_for('pages.home'))


@bp.route('/post/<post_id>/share', methods=['POST'])
@login_required
@limits(calls=10, period=60)
def share_post(post_id):
    import main as m
    try:
        post_oid = ObjectId(post_id)
        post = m.posts_conf.find_one({'_id': post_oid}, {'slug': 1, 'title': 1, 'share_count': 1})
        if not post:
            return jsonify({'error': 'Post not found'}), 404

        # Increment share count
        m.posts_conf.update_one({'_id': post_oid}, {'$inc': {'share_count': 1}})

        # Get updated count
        updated_post = m.posts_conf.find_one({'_id': post_oid}, {'share_count': 1})
        share_count = updated_post.get('share_count', 1) if updated_post else 1

        # Generate shareable URL
        share_url = url_for('blog.view_post', slug=post['slug'], _external=True)

        return jsonify({
            'success': True,
            'share_count': share_count,
            'share_url': share_url,
            'title': post.get('title', 'Check out this post on EchoWithin')
        })
    except Exception as e:
        current_app.logger.error(f"Error tracking share for post {post_id}: {e}")
        return jsonify({'error': 'Internal error'}), 500


@bp.route('/api/post/<post_id>/share-data')
def get_share_data(post_id):
    import main as m
    try:
        post_oid = ObjectId(post_id)
        post = m.posts_conf.find_one({'_id': post_oid}, {'slug': 1, 'title': 1, 'content': 1, 'share_count': 1})
        if not post:
            return jsonify({'error': 'Post not found'}), 404

        share_url = url_for('blog.view_post', slug=post['slug'], _external=True)
        title = post.get('title', 'Check out this post')

        content = post.get('content', '')
        # Strip HTML and truncate
        clean_content = re.sub('<[^<]+?>', '', content)
        description = clean_content[:150] + '...' if len(clean_content) > 150 else clean_content

        # URL-encode for share links
        from urllib.parse import quote
        encoded_url = quote(share_url, safe='')
        encoded_title = quote(title, safe='')
        encoded_text = quote(f"{title} - {description}", safe='')

        return jsonify({
            'share_url': share_url,
            'title': title,
            'description': description,
            'share_count': post.get('share_count', 0),
            'platforms': {
                'twitter': f"https://twitter.com/intent/tweet?url={encoded_url}&text={encoded_title}",
                'facebook': f"https://www.facebook.com/sharer/sharer.php?u={encoded_url}",
                'linkedin': f"https://www.linkedin.com/sharing/share-offsite/?url={encoded_url}",
                'whatsapp': f"https://wa.me/?text={encoded_text}%20{encoded_url}",
                'telegram': f"https://t.me/share/url?url={encoded_url}&text={encoded_title}",
                'reddit': f"https://reddit.com/submit?url={encoded_url}&title={encoded_title}",
                'email': f"mailto:?subject={encoded_title}&body={encoded_text}%0A%0A{encoded_url}"
            }
        })
    except Exception as e:
        current_app.logger.error(f"Error getting share data for post {post_id}: {e}")
        return jsonify({'error': 'Internal error'}), 500
