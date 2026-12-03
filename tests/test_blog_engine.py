import pytest
import datetime
from bson.objectid import ObjectId
from unittest.mock import MagicMock, patch
import security


class TestPostSlugAndModel:
    """Tests for post slug generation and metadata formatting."""

    def test_post_document_structure(self):
        now = datetime.datetime.now(datetime.timezone.utc)
        post = {
            '_id': ObjectId(),
            'title': 'My First Post',
            'slug': 'my-first-post',
            'content': 'Hello world markdown content',
            'author': 'testuser',
            'author_id': ObjectId(),
            'timestamp': now,
            'likes_count': 5,
            'comment_count': 2,
            'view_count': 42,
            'reactions': {
                'heart': ['507f1f77bcf86cd799439011'],
                'wow': [],
                'insightful': []
            },
            'is_pinned': False,
            'is_suppressed': False,
            'moderation_status': 'cleared'
        }
        assert post['timestamp'].tzinfo == datetime.timezone.utc
        assert post['slug'] == 'my-first-post'
        assert isinstance(post['reactions'], dict)


class TestReactionsSystem:
    """Tests for multi-reaction toggles."""

    def test_reaction_types_allowed(self):
        valid_reactions = ['heart', 'wow', 'insightful', 'laugh', 'sad']
        assert len(valid_reactions) == 5
        assert 'heart' in valid_reactions
        assert 'insightful' in valid_reactions

    def test_reaction_toggle_logic(self):
        reactions = {
            'heart': ['user_1', 'user_2'],
            'wow': ['user_3']
        }
        user_id = 'user_1'

        # If user_1 unreacts heart
        reactions['heart'].remove(user_id)
        assert user_id not in reactions['heart']

        # If user_1 reacts wow
        reactions['wow'].append(user_id)
        assert user_id in reactions['wow']


class TestCommentTree:
    """Tests for nested comment reply structure."""

    def test_comment_document_structure(self):
        now = datetime.datetime.now(datetime.timezone.utc)
        parent_comment = {
            '_id': ObjectId(),
            'post_slug': 'my-first-post',
            'author': 'alice',
            'author_id': ObjectId(),
            'content': 'Great post!',
            'created_at': now,
            'is_deleted': False,
            'parent_id': None
        }
        child_reply = {
            '_id': ObjectId(),
            'post_slug': 'my-first-post',
            'author': 'bob',
            'author_id': ObjectId(),
            'content': 'I agree with Alice',
            'created_at': now,
            'is_deleted': False,
            'parent_id': parent_comment['_id']
        }
        assert parent_comment['created_at'].tzinfo == datetime.timezone.utc
        assert child_reply['parent_id'] == parent_comment['_id']


class TestBlogEndpointsAccess:
    """Tests for public blog endpoints and auth requirements."""

    def test_blog_public_feed_accessible(self, client):
        res = client.get('/blog', follow_redirects=True)
        assert res.status_code == 200

    def test_create_post_requires_auth(self, client):
        res = client.get('/post')
        assert res.status_code in [302, 401]

    def test_toggle_save_post_requires_auth(self, client):
        res = client.post('/api/posts/507f1f77bcf86cd799439011/save')
        assert res.status_code in [302, 401, 404]

    def test_blog_search_empty_query_redirect(self, client):
        res = client.get('/blog?query=   ')
        assert res.status_code == 302

    def test_blog_search_with_query(self, client):
        res = client.get('/blog?query=reflection')
        assert res.status_code == 200
        assert b'Search Results for "reflection"' in res.data or b'reflection' in res.data

    def test_blog_search_typesense_mock(self, client):
        import main as m
        mock_hit = {
            'document': {
                'id': '507f1f77bcf86cd799439011',
                'title': 'Mocked Search Post',
                'slug': 'mocked-search-post',
                'author_username': 'tester',
                'content': 'Searching content via Typesense'
            }
        }
        with patch.object(m._t, 'ts_posts', 'posts'), \
             patch.object(m._t, '_ts_search', return_value={'found': 1, 'hits': [mock_hit]}):
            res = client.get('/blog?query=Mocked')
            assert res.status_code == 200

    def test_advanced_search_endpoint(self, client):
        res = client.get('/search')
        assert res.status_code == 200
        assert b'Advanced Search' in res.data

    def test_advanced_search_query_execution(self, client):
        res = client.get('/search?q=hello&sort=newest')
        assert res.status_code == 200

    def test_blog_feed_tabs(self, client):
        """Verify the unified blog feed tabs render successfully."""
        res_trend = client.get('/blog?tab=trending', follow_redirects=True)
        assert res_trend.status_code == 200
        assert b'Trending' in res_trend.data
        assert b'Latest</a>' not in res_trend.data
        assert b'Most Active' in res_trend.data

        res_latest = client.get('/blog?tab=latest', follow_redirects=True)
        assert res_latest.status_code == 200
        assert b'Trending' in res_latest.data
        assert b'Latest</a>' not in res_latest.data

    def test_blog_feed_has_back_to_top_and_no_sticky_nav(self, client):
        res = client.get('/blog', follow_redirects=True)
        assert res.status_code == 200
        assert b'feed-top-btn' in res.data
        assert b'navbar-sticky' not in res.data


class TestBlogAlgorithmAndDiversity:
    """Tests for Hacker News gravity decay scoring, author diversity, and partner boosts."""

    def test_calculate_post_gravity_score(self):
        from blueprints.blog import calculate_post_gravity_score
        now = datetime.datetime.now(datetime.timezone.utc)
        
        # New post with moderate engagement
        new_post = {
            'timestamp': now - datetime.timedelta(hours=1),
            'likes_count': 5,
            'comment_count': 2,
            'share_count': 1,
            'view_count': 50
        }
        # Older post (7 days ago) with high engagement
        old_post = {
            'timestamp': now - datetime.timedelta(days=7),
            'likes_count': 20,
            'comment_count': 10,
            'share_count': 5,
            'view_count': 500
        }

        score_new = calculate_post_gravity_score(new_post, now)
        score_old = calculate_post_gravity_score(old_post, now)

        assert score_new > 0
        assert score_old > 0
        assert score_new == pytest.approx(18.982871012482665)

    def test_partner_and_tag_boosts(self):
        from blueprints.blog import calculate_post_gravity_score
        now = datetime.datetime.now(datetime.timezone.utc)
        post = {
            'author_id': 'partner_123',
            'timestamp': now - datetime.timedelta(hours=2),
            'likes_count': 2,
            'tags': ['travel', 'love']
        }
        base_score = calculate_post_gravity_score(post, now)
        partner_score = calculate_post_gravity_score(post, now, partner_ids={'partner_123'})
        tag_score = calculate_post_gravity_score(post, now, user_tag_scores={'travel': 5})

        assert partner_score > base_score
        assert tag_score > base_score

    def test_author_interest_boost(self):
        from blueprints.blog import calculate_post_gravity_score
        now = datetime.datetime.now(datetime.timezone.utc)
        post = {
            'author_id': 'author_123',
            'timestamp': now - datetime.timedelta(hours=2),
            'likes_count': 2,
            'tags': ['general']
        }

        base_score = calculate_post_gravity_score(post, now)
        author_score = calculate_post_gravity_score(post, now, user_author_scores={'author_123': 5})

        assert author_score > base_score

    def test_bond_partner_lookup_supports_current_schema(self):
        import blueprints.blog as blog
        from blueprints.blog import _get_bond_partner_ids
        blog._bond_partners_memory_cache.clear()
        user_id = ObjectId('507f1f77bcf86cd799439011')
        partner_id = ObjectId('507f1f77bcf86cd799439022')
        user = MagicMock(is_authenticated=True, id=str(user_id))
        db = MagicMock()
        db.redis_cache = None
        db.bonds_conf.find.return_value = [{
            'user_a_id': user_id,
            'user_b_id': partner_id,
            'status': 'active'
        }]

        partner_ids = _get_bond_partner_ids(db, user)

        assert str(partner_id) in partner_ids

    def test_bond_partner_lookup_is_cached(self):
        import blueprints.blog as blog
        from blueprints.blog import _get_bond_partner_ids
        blog._bond_partners_memory_cache.clear()
        user_id = ObjectId('507f1f77bcf86cd7994390aa')
        partner_id = ObjectId('507f1f77bcf86cd7994390bb')
        user = MagicMock(is_authenticated=True, id=str(user_id))
        db = MagicMock()
        db.redis_cache = None
        db.bonds_conf.find.return_value = [{'user_a_id': user_id, 'user_b_id': partner_id, 'status': 'active'}]

        _get_bond_partner_ids(db, user)
        _get_bond_partner_ids(db, user)

        assert db.bonds_conf.find.call_count == 1

    def test_apply_author_diversity(self):
        from blueprints.blog import apply_author_diversity
        # Author A has 5 posts, Author B has 2 posts, Author C has 1 post
        posts = [
            {'_id': '1', 'author_id': 'A'},
            {'_id': '2', 'author_id': 'A'},
            {'_id': '3', 'author_id': 'A'},
            {'_id': '4', 'author_id': 'A'},
            {'_id': '5', 'author_id': 'B'},
            {'_id': '6', 'author_id': 'B'},
            {'_id': '7', 'author_id': 'C'}
        ]
        diverse = apply_author_diversity(posts, max_per_author=2, target_count=5)
        # Should pick A (2), B (2), C (1)
        a_count = sum(1 for p in diverse if p['author_id'] == 'A')
        b_count = sum(1 for p in diverse if p['author_id'] == 'B')
        assert a_count <= 2
        assert b_count <= 2
        assert len(diverse) == 5


    def test_pagination_window_first_page(self):
        from blueprints.blog import _pagination_window
        assert _pagination_window(1, 10) == [1, 2, None, 10]

    def test_pagination_window_middle_page(self):
        from blueprints.blog import _pagination_window
        assert _pagination_window(5, 10) == [1, None, 4, 5, 6, None, 10]

    def test_pagination_window_last_page(self):
        from blueprints.blog import _pagination_window
        assert _pagination_window(10, 10) == [1, None, 9, 10]

    def test_pagination_window_single_page(self):
        from blueprints.blog import _pagination_window
        assert _pagination_window(1, 1) == []

    def test_feed_sort_key_orders_by_score_then_time_then_id(self):
        from blueprints.blog import _feed_sort_key
        now = datetime.datetime.now(datetime.timezone.utc)
        older = {'_id': ObjectId('507f1f77bcf86cd799439011'), 'timestamp': now - datetime.timedelta(hours=2), '_feed_score': 1.0}
        newer = {'_id': ObjectId('507f1f77bcf86cd799439012'), 'timestamp': now, '_feed_score': 1.0}
        lower = {'_id': ObjectId('507f1f77bcf86cd799439013'), 'timestamp': now, '_feed_score': 0.5}

        assert sorted([older, lower, newer], key=_feed_sort_key) == [newer, older, lower]


class _FeedCursor:
    def __init__(self, docs):
        self._docs = list(docs)

    def sort(self, *args, **kwargs):
        return self

    def skip(self, count):
        self._docs = self._docs[count:]
        return self

    def limit(self, count):
        self._docs = self._docs[:count]
        return self

    def __iter__(self):
        return iter(self._docs)


def _feed_posts(count, now=None):
    now = now or datetime.datetime.now(datetime.timezone.utc)
    posts = []
    for i in range(count):
        posts.append({
            '_id': ObjectId(f'507f1f77bcf86cd79943{i:04d}'[:24]),
            'slug': f'post-{i}',
            'title': f'Post {i}',
            'content': f'Body {i}',
            'author': f'author{i}',
            'author_id': ObjectId(f'507f1f77bcf86cd79944{i:04d}'[:24]),
            'timestamp': now - datetime.timedelta(hours=i),
            'likes_count': 0,
            'comment_count': 0,
            'share_count': 0,
            'view_count': 0,
            'tags': [],
            'is_pinned': False,
            'status': 'published',
            'reactions': {},
            'image_url': None,
            'image_urls': [],
            'video_url': None,
        })
    return posts


def _install_feed_mocks(monkeypatch, pinned=None, recent=None, engaged=None, archive=None):
    import main as m
    from cachetools import TTLCache

    pinned = pinned or []
    recent = recent or []
    engaged = engaged or []
    archive = archive or []

    def fake_find(query=None, projection=None, *args, **kwargs):
        query = query or {}
        if query.get('is_pinned') is True:
            return _FeedCursor(pinned)
        if isinstance(query.get('_id'), dict) and '$in' in query['_id']:
            return _FeedCursor(pinned + recent)
        timestamp_filter = query.get('timestamp')
        if isinstance(timestamp_filter, dict) and '$lt' in timestamp_filter:
            return _FeedCursor(archive)
        if isinstance(timestamp_filter, dict) and '$gte' in timestamp_filter:
            return _FeedCursor(engaged)
        return _FeedCursor(recent)

    def fake_prepare(posts):
        for post in posts:
            post['url'] = '/blog/post/' + post.get('slug', '')
            post.setdefault('comment_count', 0)
        return posts

    monkeypatch.setattr(m, 'posts_conf', MagicMock(find=fake_find))
    monkeypatch.setattr(m, 'comments_conf', MagicMock())
    monkeypatch.setattr(m, 'prepare_posts', fake_prepare)
    monkeypatch.setattr(m, 'blog_feed_cache', TTLCache(maxsize=32, ttl=60))
    class FeedRedis:
        def __init__(self):
            self.data = {}
        def get(self, key):
            return self.data.get(key)
        def setex(self, key, ttl, value):
            self.data[key] = value
        def incr(self, key):
            self.data[key] = int(self.data.get(key, 0)) + 1
            return self.data[key]
        def expire(self, key, ttl):
            return True
        def delete(self, key):
            self.data.pop(key, None)
        def pipeline(self):
            return FeedPipeline(self)
    class FeedPipeline:
        def __init__(self, redis):
            self.redis = redis
            self.commands = []
        def get(self, key):
            self.commands.append(('get', key))
        def incr(self, key):
            self.commands.append(('incr', key))
        def expire(self, key, ttl):
            self.commands.append(('expire', key, ttl))
        def execute(self):
            results = []
            for command in self.commands:
                if command[0] == 'get':
                    results.append(self.redis.get(command[1]))
                elif command[0] == 'incr':
                    results.append(self.redis.incr(command[1]))
                else:
                    results.append(self.redis.expire(command[1], command[2]))
            return results
    monkeypatch.setattr(m, 'redis_cache', FeedRedis())


class TestBlogFeedPagination:
    def test_feed_splits_into_stable_pages(self, app, monkeypatch):
        import blueprints.blog as blog

        now = datetime.datetime.now(datetime.timezone.utc)
        posts = _feed_posts(30, now)
        _install_feed_mocks(monkeypatch, recent=posts)

        with app.app_context():
            posts1, page1, total_pages1, total1 = blog.get_blog_feed_page('trending', 1, seed='stable')
            posts2, page2, total_pages2, total2 = blog.get_blog_feed_page('trending', 2, seed='stable')

        assert (page1, page2) == (1, 2)
        assert total_pages1 == total_pages2 == 2
        assert total1 == total2 == 30
        assert len(posts1) == 15
        assert len(posts2) == 15
        assert {str(p['_id']) for p in posts1}.isdisjoint({str(p['_id']) for p in posts2})

    def test_last_page_is_partial(self, app, monkeypatch):
        import blueprints.blog as blog

        _install_feed_mocks(monkeypatch, recent=_feed_posts(30))
        with app.app_context():
            posts, page, total_pages, total = blog.get_blog_feed_page('trending', 2, seed='partial')

        assert page == 2
        assert total_pages == 2
        assert total == 30
        assert len(posts) == 15

    def test_out_of_range_page_clamps_to_last(self, app, monkeypatch):
        import blueprints.blog as blog

        _install_feed_mocks(monkeypatch, recent=_feed_posts(30))
        with app.app_context():
            posts, page, total_pages, total = blog.get_blog_feed_page('trending', 99, seed='clamp')

        assert page == 2
        assert len(posts) == 15

    def test_invalid_page_falls_back_to_first(self, app, monkeypatch):
        import blueprints.blog as blog

        _install_feed_mocks(monkeypatch, recent=_feed_posts(30))
        with app.app_context():
            posts, page, total_pages, total = blog.get_blog_feed_page('trending', 'abc', seed='invalid')

        assert page == 1
        assert len(posts) == 15

    def test_empty_feed_returns_single_empty_page(self, app, monkeypatch):
        import blueprints.blog as blog

        _install_feed_mocks(monkeypatch)
        with app.app_context():
            posts, page, total_pages, total = blog.get_blog_feed_page('trending', 1)

        assert page == 1
        assert posts == []
        assert total_pages == 1
        assert total == 0

    def test_pinned_posts_lead_page_one_only(self, app, monkeypatch):
        import blueprints.blog as blog

        now = datetime.datetime.now(datetime.timezone.utc)
        pinned = _feed_posts(1, now)
        pinned[0]['is_pinned'] = True
        pinned[0]['pinned_at'] = now
        recent = _feed_posts(30, now)
        _install_feed_mocks(monkeypatch, pinned=pinned, recent=recent)

        with app.app_context():
            posts1, _, _, _ = blog.get_blog_feed_page('trending', 1, seed='pinned')
            posts2, _, _, _ = blog.get_blog_feed_page('trending', 2, seed='pinned')

        assert str(posts1[0]['_id']) == str(pinned[0]['_id'])
        assert str(pinned[0]['_id']) not in {str(p['_id']) for p in posts2}

    def test_feed_reaches_posts_beyond_the_old_candidate_window(self, app, monkeypatch):
        import blueprints.blog as blog

        posts = _feed_posts(150)
        _install_feed_mocks(monkeypatch, recent=posts)

        with app.app_context():
            last_page, page, total_pages, total = blog.get_blog_feed_page('trending', 13)

        assert (page, total_pages, total) == (10, 10, 150)
        assert len(last_page) == 15

    def test_feed_order_is_deterministic(self, app, monkeypatch):
        import blueprints.blog as blog

        _install_feed_mocks(monkeypatch, recent=_feed_posts(20))
        with app.app_context():
            first, _, _, _ = blog.get_blog_feed_page('trending', 1, seed='same')
            second, _, _, _ = blog.get_blog_feed_page('trending', 1, seed='same')

        assert [str(p['_id']) for p in first] == [str(p['_id']) for p in second]

    def test_same_seed_keeps_every_post_on_one_page_only(self, app, monkeypatch):
        import blueprints.blog as blog

        now = datetime.datetime.now(datetime.timezone.utc)
        posts = _feed_posts(45, now - datetime.timedelta(days=4))
        _install_feed_mocks(monkeypatch, recent=posts)
        with app.app_context():
            pages = [blog.get_blog_feed_page('trending', page, seed='all-pages')[0] for page in (1, 2, 3)]
        ids = [str(post['_id']) for page in pages for post in page]
        assert len(ids) == len(set(ids)) == 45

    def test_different_seeds_change_old_post_order(self, app, monkeypatch):
        import blueprints.blog as blog

        posts = _feed_posts(30, datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=5))
        _install_feed_mocks(monkeypatch, recent=posts)
        with app.app_context():
            first = blog.get_blog_feed_page('trending', 1, seed='seed-a')[0]
            second = blog.get_blog_feed_page('trending', 1, seed='seed-b')[0]
        assert [str(p['_id']) for p in first] != [str(p['_id']) for p in second]

    def test_seen_penalty_moves_served_post_down_after_order_rebuild(self, app, monkeypatch):
        import blueprints.blog as blog
        import main as m

        posts = _feed_posts(30, datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=5))
        _install_feed_mocks(monkeypatch, recent=posts)
        with app.app_context():
            first = blog.get_blog_feed_page('trending', 1, seed='seen-test')[0]
            served_id = str(first[0]['_id'])
            viewer = 'guest:anonymous'
            m.redis_cache.incr(f'blogfeed:seen:{viewer}:{served_id}')
            m.redis_cache.incr(f'blogfeed:seen:{viewer}:{served_id}')
            m.redis_cache.delete(f'blogfeed:order:{viewer}:trending:seen-test')
            rebuilt = blog.get_blog_feed_page('trending', 1, seed='seen-test')[0]
        assert served_id not in [str(p['_id']) for p in rebuilt[:1]]

    def test_old_unseen_post_is_rediscovered_on_first_page(self, app, monkeypatch):
        import blueprints.blog as blog

        now = datetime.datetime.now(datetime.timezone.utc)
        posts = _feed_posts(30, now - datetime.timedelta(hours=1))
        old_post = _feed_posts(1, now - datetime.timedelta(days=90))[0]
        old_post['_id'] = ObjectId('507f1f77bcf86cd7994390ee')
        posts.append(old_post)
        _install_feed_mocks(monkeypatch, recent=posts)
        with app.app_context():
            first_page = blog.get_blog_feed_page('trending', 1, seed='rediscover')[0]
        assert str(old_post['_id']) in {str(p['_id']) for p in first_page}

    def test_single_author_feed_preserves_all_posts(self, app, monkeypatch):
        import blueprints.blog as blog

        posts = _feed_posts(20, datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=5))
        for post in posts:
            post['author_id'] = ObjectId('507f1f77bcf86cd7994390aa')
        _install_feed_mocks(monkeypatch, recent=posts)
        with app.app_context():
            page, _, _, total = blog.get_blog_feed_page('trending', 1, seed='one-author')
        assert total == 20
        assert len(page) == 15

    def test_feed_works_when_redis_raises(self, app, monkeypatch):
        import blueprints.blog as blog
        import main as m

        class BrokenRedis:
            def get(self, key):
                raise ConnectionError('redis unavailable')
        posts = _feed_posts(18, datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=3))
        _install_feed_mocks(monkeypatch, recent=posts)
        monkeypatch.setattr(m, 'redis_cache', BrokenRedis())
        with app.app_context():
            result, page, total_pages, total = blog.get_blog_feed_page('trending', 1, seed='offline')
        assert (page, total_pages, total) == (1, 2, 18)
        assert len(result) == 15

    def test_author_balance_demotes_third_post(self, app, monkeypatch):
        import blueprints.blog as blog

        now = datetime.datetime.now(datetime.timezone.utc)
        author_a = ObjectId('507f1f77bcf86cd7994390aa')
        author_b = ObjectId('507f1f77bcf86cd7994390bb')
        posts = []
        for i, likes in enumerate([100, 90, 80]):
            post = _feed_posts(1, now)[0]
            post['_id'] = ObjectId(f'507f1f77bcf86cd79943{i:04d}'[:24])
            post['author_id'] = author_a
            post['author'] = 'author-a'
            post['likes_count'] = likes
            posts.append(post)
        post_b = _feed_posts(1, now)[0]
        post_b['_id'] = ObjectId('507f1f77bcf86cd7994390cc')
        post_b['author_id'] = author_b
        post_b['author'] = 'author-b'
        post_b['likes_count'] = 50
        posts.append(post_b)

        _install_feed_mocks(monkeypatch, recent=posts)
        with app.app_context():
            page, _, _, _ = blog.get_blog_feed_page('trending', 1)

        order = [str(p['_id']) for p in page]
        authors = [next(str(p['author_id']) for p in page if str(p['_id']) == post_id) for post_id in order]
        assert all(not (authors[i] == authors[i + 1] == authors[i + 2]) for i in range(len(authors) - 2))
        assert set(order) == {str(p['_id']) for p in posts}

    def test_author_balance_surfaces_other_authors_before_repeats(self, app, monkeypatch):
        import blueprints.blog as blog

        now = datetime.datetime.now(datetime.timezone.utc)
        author_a = ObjectId('507f1f77bcf86cd7994390aa')
        author_b = ObjectId('507f1f77bcf86cd7994390bb')
        author_c = ObjectId('507f1f77bcf86cd7994390cc')
        posts = []
        for i in range(20):
            post = _feed_posts(1, now)[0]
            post['_id'] = ObjectId(f'507f1f77bcf86cd79943{i:04d}'[:24])
            post['author_id'] = author_a
            post['author'] = 'author-a'
            post['likes_count'] = 100 - i
            posts.append(post)
        for author_id, author_name, likes in ((author_b, 'author-b', 10), (author_c, 'author-c', 5)):
            post = _feed_posts(1, now)[0]
            post['_id'] = ObjectId(f'507f1f77bcf86cd79945{likes:04d}'[:24])
            post['author_id'] = author_id
            post['author'] = author_name
            post['likes_count'] = likes
            posts.append(post)

        _install_feed_mocks(monkeypatch, recent=posts)
        with app.app_context():
            page, _, _, _ = blog.get_blog_feed_page('trending', 1)

        authors = [str(p['author_id']) for p in page]
        assert authors[0] == str(author_a)
        assert not (authors[0] == authors[1] == authors[2])
        assert str(author_b) in authors[:4]
        assert str(author_c) in authors


class TestBlogPaginationRoutes:
    def test_seedless_visit_redirects_to_seeded_canonical_page(self, client, monkeypatch):
        _install_feed_mocks(monkeypatch, recent=_feed_posts(30))
        response = client.get('/blog')
        assert response.status_code == 302
        assert 's=' in response.location

    def test_blog_page_two_renders_accessible_pagination(self, client, monkeypatch):
        _install_feed_mocks(monkeypatch, recent=_feed_posts(30))

        res = client.get('/blog?page=2&s=test-seed')

        assert res.status_code == 200
        assert b'aria-current="page"' in res.data
        assert b'rel="prev"' in res.data
        assert b'rel="next"' not in res.data
        assert b'Post 15' in res.data

    def test_blog_page_title_and_canonical_include_page(self, client, monkeypatch):
        _install_feed_mocks(monkeypatch, recent=_feed_posts(30))

        res = client.get('/blog?page=2&s=test-seed')

        assert b'<title>EchoWithin Blog - Page 2</title>' in res.data
        assert b'rel="canonical" href="https://echowithin.xyz/blog?page=2"' in res.data
        assert b's=test-seed' in res.data

    def test_blog_out_of_range_page_clamps(self, client, monkeypatch):
        _install_feed_mocks(monkeypatch, recent=_feed_posts(30))

        res = client.get('/blog?page=999&s=test-seed')

        assert res.status_code == 200
        assert b'aria-current="page">2</span>' in res.data

    def test_blog_invalid_page_renders_first(self, client, monkeypatch):
        _install_feed_mocks(monkeypatch, recent=_feed_posts(30))

        res = client.get('/blog?page=abc&s=test-seed')

        assert res.status_code == 200
        assert b'Post 0' in res.data

    def test_blog_feed_api_is_gone(self, client):
        assert client.get('/api/blog/feed').status_code == 404

    def test_blog_empty_feed_renders_empty_state(self, client, monkeypatch):
        _install_feed_mocks(monkeypatch)

        res = client.get('/blog', follow_redirects=True)

        assert res.status_code == 200
        assert b'No posts found' in res.data
        assert b'pagination-nav' not in res.data

    def test_blog_first_page_canonical_omits_page(self, client, monkeypatch):
        _install_feed_mocks(monkeypatch, recent=_feed_posts(30))

        res = client.get('/blog', follow_redirects=True)

        assert b'rel="canonical" href="https://echowithin.xyz/blog"' in res.data

    def test_search_out_of_range_page_clamps(self, client, monkeypatch):
        import main as m

        posts = _feed_posts(30)
        monkeypatch.setattr(m._t, 'ts_posts', None)
        monkeypatch.setattr(m, 'posts_conf', MagicMock(
            find=lambda *a, **k: _FeedCursor(posts),
            count_documents=lambda *a, **k: 30,
        ))
        monkeypatch.setattr(m, 'prepare_posts', lambda p: p)

        res = client.get('/blog?query=reflection&page=99')

        assert res.status_code == 200
        assert b'aria-current="page">2</span>' in res.data

    def test_blog_pagination_shows_ellipsis_for_many_pages(self, client, monkeypatch):
        _install_feed_mocks(monkeypatch, recent=_feed_posts(120))

        res = client.get('/blog?page=5&s=test-seed')

        assert res.status_code == 200
        assert b'&hellip;' in res.data
        assert b'aria-current="page">5</span>' in res.data

    def test_blog_for_you_tab_keeps_tab_in_pagination(self, client, monkeypatch):
        _install_feed_mocks(monkeypatch, recent=_feed_posts(30))

        res = client.get('/blog?tab=for_you&page=2&s=test-seed')

        assert res.status_code == 200
        assert b'tab=for_you' in res.data
        assert b'aria-current="page">2</span>' in res.data

    def test_search_pagination_preserves_query(self, client, monkeypatch):
        import main as m

        posts = _feed_posts(30)
        monkeypatch.setattr(m._t, 'ts_posts', None)
        monkeypatch.setattr(m, 'posts_conf', MagicMock(
            find=lambda *a, **k: _FeedCursor(posts),
            count_documents=lambda *a, **k: 30,
        ))
        monkeypatch.setattr(m, 'prepare_posts', lambda p: p)

        res = client.get('/blog?query=reflection&page=2')

        assert res.status_code == 200
        assert b'query=reflection' in res.data
        assert b'page=2' in res.data
        assert b'aria-current="page">2</span>' in res.data


class TestCoopGamesApi:
    """Tests for cooperative games dynamic prompt and word generation endpoints."""

    def test_coop_prompt_api(self, client):
        res = client.get('/api/games/coop/prompt?category=romance')
        assert res.status_code == 200
        data = res.get_json()
        assert data['status'] == 'success'
        assert 'word' in data
        assert 'hint' in data
        assert 'category_label' in data

    def test_coop_words_api(self, client):
        res = client.get('/api/games/coop/words?count=25')
        assert res.status_code == 200
        data = res.get_json()
        assert data['status'] == 'success'
        assert len(data['words']) == 25



