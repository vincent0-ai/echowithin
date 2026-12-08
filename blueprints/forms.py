from flask import Blueprint, jsonify, render_template

bp = Blueprint('forms', __name__)


def _removed_page():
    return render_template(
        'feature_removed.html',
        title='Feature removed - EchoWithin',
        message='Forms are no longer part of EchoWithin.'
    ), 410


def _removed_api():
    return jsonify({'error': 'Forms have been removed'}), 410


@bp.route('/forms')
@bp.route('/forms/create', methods=['GET', 'POST'])
@bp.route('/forms/<share_id>/edit', methods=['GET', 'POST'])
@bp.route('/f/<share_id>', methods=['GET'])
@bp.route('/forms/<share_id>/responses')
@bp.route('/forms/<share_id>/responses/export')
def forms_removed_page(share_id=None):
    return _removed_page()


@bp.route('/f/<share_id>/submit', methods=['POST'])
@bp.route('/forms/<share_id>/deactivate', methods=['POST'])
@bp.route('/forms/<share_id>/delete', methods=['POST'])
@bp.route('/api/forms/create', methods=['POST'])
@bp.route('/api/forms/<share_id>/edit', methods=['POST'])
@bp.route('/api/forms/<share_id>/stats', methods=['GET'])
def forms_removed_api(share_id=None):
    return _removed_api()
