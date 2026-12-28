# app/blueprints/upload.py
"""Index dashboard, upload drop-zone, and generic file uploads."""
from flask import Blueprint, current_app, jsonify, render_template, request

from ..services.error_handling import error_handler
from ..utils import file_io, validators

upload_bp = Blueprint('upload', __name__)


@upload_bp.route('/')
def index():
    """System health dashboard: agents + scanner availability.
    Live data is fetched async by the page's JS via /health (single
    request returns scanner inventory + EDR agent reachability)."""
    deps = current_app.extensions['litterbox']
    return render_template(
        'dashboard.html',
        config=current_app.config,
        edr_profiles=deps.edr_registry.list_profiles(),
    )


@upload_bp.route('/upload', methods=['GET'])
def upload_page():
    """Upload drop-zone — renders the analysis-mode picker."""
    deps = current_app.extensions['litterbox']
    return render_template(
        'upload.html',
        config=current_app.config,
        edr_profiles=deps.edr_registry.list_profiles(),
    )


def _parse_upload_exec_timeout(form):
    """Parse optional `exec_timeout` form field (seconds, 0..1800) at upload time."""
    raw = form.get('exec_timeout')
    if raw is None or str(raw).strip() == '':
        return None, None
    try:
        value = int(str(raw).strip())
    except (TypeError, ValueError):
        return None, 'exec_timeout must be an integer between 0 and 1800 seconds'
    if value < 0 or value > 1800:
        return None, 'exec_timeout must be between 0 and 1800 seconds'
    return value, None


@upload_bp.route('/upload', methods=['POST'])
@error_handler
def upload_file():
    app = current_app
    app.logger.debug("Received a file upload request.")

    if 'file' not in request.files:
        app.logger.debug("No file part in the request.")
        return jsonify({'error': 'No file part'}), 400

    file = request.files['file']
    if file.filename == '':
        app.logger.debug("No file selected for upload.")
        return jsonify({'error': 'No selected file'}), 400

    if not (file and validators.allowed_file(file.filename, app.config['utils']['allowed_extensions'])):
        app.logger.debug(f"File type of '{file.filename}' is not allowed.")
        return jsonify({'error': 'File type not allowed'}), 400

    exec_timeout, timeout_err = _parse_upload_exec_timeout(request.form)
    if timeout_err:
        return jsonify({'error': timeout_err}), 400

    app.logger.debug(
        f"File '{file.filename}' is allowed. Attempting to save "
        f"(exec_timeout={exec_timeout})."
    )
    file_info = file_io.save_uploaded_file(file, app.config, exec_timeout=exec_timeout)
    app.logger.debug(f"File '{file.filename}' uploaded and saved successfully.")
    return jsonify({
        'message': 'File uploaded successfully',
        'file_info': file_info,
    }), 200
