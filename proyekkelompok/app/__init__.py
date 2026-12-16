from flask import Flask, jsonify, redirect, request, url_for
from flask_jwt_extended import JWTManager, unset_jwt_cookies
import os

def create_app():
    basedir = os.path.abspath(os.path.dirname(__file__))
    template_dir = os.path.join(os.path.dirname(basedir), 'templates')

    app = Flask(__name__, template_folder=template_dir)

    # Load configuration
    app.config.from_object('config.Config')
    app.config['UPLOAD_FOLDER'] = os.path.join(app.instance_path, 'private_uploads')
    jwt = JWTManager(app)

    def token_error_response(message):
        if request.path.startswith('/api/'):
            response = jsonify({'error': message})
            response.status_code = 401
        else:
            response = redirect(url_for('main.login'))
        unset_jwt_cookies(response)
        return response

    @jwt.unauthorized_loader
    def missing_token(_reason):
        return token_error_response('Login diperlukan.')

    @jwt.invalid_token_loader
    def invalid_token(_reason):
        return token_error_response('Token autentikasi tidak valid. Silakan masuk kembali.')

    @jwt.expired_token_loader
    def expired_token(_jwt_header, _jwt_payload):
        return token_error_response('Sesi berakhir. Silakan masuk kembali.')

    @app.before_request
    def protect_legacy_uploads():
        if request.endpoint == 'static' and request.path.startswith('/static/uploads/'):
            return jsonify({'error': 'Foto laporan hanya dapat diakses melalui laporan terkait.'}), 404

    @app.errorhandler(413)
    def request_too_large(error):
        return jsonify({'error': 'Ukuran foto maksimal 5 MB.'}), 413

    # Register blueprints
    from app.routes import main_bp
    app.register_blueprint(main_bp)

    return app