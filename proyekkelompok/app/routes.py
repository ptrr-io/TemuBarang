from functools import wraps
import os
import re
import secrets
import uuid
from urllib.parse import urlsplit

from flask import Blueprint, current_app, flash, jsonify, redirect, render_template, request, send_from_directory, session, url_for
from flask_jwt_extended import (
    create_access_token,
    get_jwt,
    set_access_cookies,
    unset_jwt_cookies,
    verify_jwt_in_request,
)
from flask_jwt_extended.exceptions import JWTExtendedException
from jwt.exceptions import InvalidTokenError
import pymysql
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

main_bp = Blueprint('main', __name__)
PHOTO_SIGNATURES = {
    '.jpg': lambda header: header.startswith(b'\xff\xd8\xff'),
    '.jpeg': lambda header: header.startswith(b'\xff\xd8\xff'),
    '.png': lambda header: header.startswith(b'\x89PNG\r\n\x1a\n'),
    '.gif': lambda header: header.startswith((b'GIF87a', b'GIF89a')),
    '.webp': lambda header: header[:4] == b'RIFF' and header[8:12] == b'WEBP',
}


def get_db_connection(dict_cursor=False):
    options = {
        'host': current_app.config['DB_HOST'],
        'user': current_app.config['DB_USER'],
        'password': current_app.config['DB_PASSWORD'],
        'database': current_app.config['DB_NAME']
    }
    if dict_cursor:
        options['cursorclass'] = pymysql.cursors.DictCursor
    return pymysql.connect(**options)


def verify_password(stored_password, password):
    if stored_password.startswith(('scrypt:', 'pbkdf2:')):
        return check_password_hash(stored_password, password)
    return secrets.compare_digest(stored_password.encode('utf-8'), password.encode('utf-8'))


def save_report_photo(photo):
    safe_name = secure_filename(photo.filename or '')
    extension = os.path.splitext(safe_name)[1].lower()
    signature = PHOTO_SIGNATURES.get(extension)
    header = photo.stream.read(12)
    photo.stream.seek(0)
    if not signature or not signature(header):
        raise ValueError('Pilih file gambar JPG, PNG, GIF, atau WEBP yang valid.')

    filename = f'{uuid.uuid4().hex}{extension}'
    upload_folder = current_app.config['UPLOAD_FOLDER']
    os.makedirs(upload_folder, exist_ok=True)
    file_path = os.path.join(upload_folder, filename)
    photo.save(file_path)
    return f'private:{filename}', file_path


def ensure_auth_schema():
    admin_username = current_app.config.get('ADMIN_USERNAME', '')
    admin_password = current_app.config.get('ADMIN_PASSWORD', '')
    admin_name = current_app.config.get('ADMIN_NAME', 'Administrator')
    if bool(admin_username) != bool(admin_password):
        raise RuntimeError('ADMIN_USERNAME dan ADMIN_PASSWORD harus diatur bersamaan.')
    if admin_password and len(admin_password) < 8:
        raise RuntimeError('ADMIN_PASSWORD harus memiliki minimal 8 karakter.')

    connection = get_db_connection()
    try:
        with connection.cursor() as cursor:
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS pengguna (
                    id_pengguna INT AUTO_INCREMENT PRIMARY KEY,
                    nama VARCHAR(120) NOT NULL,
                    username VARCHAR(80) NOT NULL UNIQUE,
                    password_hash VARCHAR(255) NOT NULL,
                    peran VARCHAR(20) NOT NULL DEFAULT 'user',
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """)
            if admin_username:
                cursor.execute("SELECT peran FROM pengguna WHERE username = %s", (admin_username,))
                existing_admin = cursor.fetchone()
                if existing_admin is None:
                    cursor.execute(
                        "INSERT INTO pengguna (nama, username, password_hash, peran) VALUES (%s, %s, %s, 'admin')",
                        (admin_name or 'Administrator', admin_username, generate_password_hash(admin_password))
                    )
                elif existing_admin[0] != 'admin':
                    raise RuntimeError('Username admin dari environment sudah dipakai akun non-admin.')
        connection.commit()
    finally:
        connection.close()


def get_csrf_token():
    token = session.get('_csrf_token')
    if token is None:
        token = secrets.token_urlsafe(32)
        session['_csrf_token'] = token
    return token


def get_optional_jwt_claims():
    try:
        verify_jwt_in_request(optional=True)
    except (JWTExtendedException, InvalidTokenError):
        return {}
    return get_jwt()


def has_current_user():
    return bool(get_optional_jwt_claims())


def create_access_token_for_user(user_id, name, username, role):
    claims = {
        'user_id': user_id,
        'name': name,
        'username': username,
        'role': role
    }
    return create_access_token(identity=str(user_id), additional_claims=claims)


def create_login_response(user_id, name, username, role):
    token = create_access_token_for_user(user_id, name, username, role)
    response = redirect(url_for('main.dashboard'))
    set_access_cookies(response, token)
    session.pop('_csrf_token', None)
    return response


def create_api_login_response(user_id, name, username, role):
    token = create_access_token_for_user(user_id, name, username, role)
    expires_in = int(current_app.config['JWT_ACCESS_TOKEN_EXPIRES'].total_seconds())
    return jsonify({
        'access_token': token,
        'token_type': 'Bearer',
        'expires_in': expires_in,
        'user': {
            'id': user_id,
            'name': name,
            'username': username,
            'role': role
        }
    }), 200


@main_bp.app_context_processor
def inject_template_data():
    claims = get_optional_jwt_claims()
    user = None
    if claims:
        user = {
            'id': claims.get('user_id'),
            'name': claims.get('name'),
            'username': claims.get('username'),
            'role': claims.get('role')
        }
    return {'current_user': user, 'csrf_token': get_csrf_token()}


@main_bp.before_request
def protect_state_changes():
    if request.method not in ('POST', 'PUT', 'PATCH', 'DELETE'):
        return None

    if request.path == '/api/auth/login':
        if not request.is_json:
            return jsonify({'error': 'Login API harus menggunakan JSON.'}), 415
        return None

    authenticated_with_bearer = False
    if request.path == '/api/barang' and request.method == 'POST':
        verify_jwt_in_request()
        if get_jwt().get('role') != 'user':
            return jsonify({'error': 'Admin tidak dapat membuat laporan.'}), 403
        authenticated_with_bearer = request.headers.get('Authorization', '').startswith('Bearer ')

    if request.path.startswith('/api/barang/'):
        verify_jwt_in_request()
        if get_jwt().get('role') != 'admin':
            return jsonify({'error': 'Akses hanya untuk admin.'}), 403
        authenticated_with_bearer = request.headers.get('Authorization', '').startswith('Bearer ')

    if authenticated_with_bearer:
        return None

    supplied_token = request.headers.get('X-CSRF-Token') or request.form.get('_csrf_token')
    if not supplied_token and request.is_json:
        data = request.get_json(silent=True) or {}
        supplied_token = data.get('_csrf_token')
    expected_token = session.get('_csrf_token')
    if not expected_token or not supplied_token or not secrets.compare_digest(expected_token, supplied_token):
        if request.path.startswith('/api/'):
            return jsonify({'error': 'Token keamanan tidak valid. Muat ulang halaman.'}), 400
        flash('Sesi formulir tidak valid. Silakan coba lagi.', 'error')
        return redirect(url_for('main.login'))
    return None


def login_required(view_function):
    @wraps(view_function)
    def wrapped(*args, **kwargs):
        verify_jwt_in_request()
        return view_function(*args, **kwargs)
    return wrapped


def admin_required(view_function):
    @wraps(view_function)
    def wrapped(*args, **kwargs):
        verify_jwt_in_request()
        if get_jwt().get('role') != 'admin':
            return jsonify({'error': 'Akses hanya untuk admin.'}), 403
        return view_function(*args, **kwargs)
    return wrapped


def user_required(view_function):
    @wraps(view_function)
    def wrapped(*args, **kwargs):
        verify_jwt_in_request()
        if get_jwt().get('role') != 'user':
            return jsonify({'error': 'Akses hanya untuk akun mahasiswa.'}), 403
        return view_function(*args, **kwargs)
    return wrapped


@main_bp.route('/')
def index():
    return render_template('index.html')


@main_bp.route('/login')
def login():
    if has_current_user():
        return redirect(url_for('main.dashboard'))
    return render_template('login_choice.html')


def login_as(login_role):
    if has_current_user():
        return redirect(url_for('main.dashboard'))
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        if login_role == 'admin':
            connection = get_db_connection(dict_cursor=True)
            try:
                with connection.cursor() as cursor:
                    cursor.execute("SELECT username, password FROM admin WHERE username = %s", (username,))
                    admin = cursor.fetchone()
            finally:
                connection.close()
            if admin and verify_password(admin['password'], password):
                return create_login_response(
                    admin['username'],
                    admin['username'],
                    admin['username'],
                    'admin'
                )

        ensure_auth_schema()
        connection = get_db_connection(dict_cursor=True)
        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT id_pengguna, nama, username, password_hash, peran FROM pengguna WHERE username = %s", (username,))
                user = cursor.fetchone()
        finally:
            connection.close()
        if user and verify_password(user['password_hash'], password):
            if user['peran'] != login_role:
                other_role = 'Admin' if user['peran'] == 'admin' else 'Mahasiswa'
                flash(f'Akun ini terdaftar sebagai {other_role}. Gunakan halaman login yang sesuai.', 'error')
                return render_template('auth.html', mode='login', login_role=login_role)
            return create_login_response(
                user['id_pengguna'],
                user['nama'],
                user['username'],
                user['peran']
            )
        flash('Username atau kata sandi tidak cocok.', 'error')
    return render_template('auth.html', mode='login', login_role=login_role)


@main_bp.route('/login/admin', methods=['GET', 'POST'])
def admin_login():
    return login_as('admin')


@main_bp.route('/login/mahasiswa', methods=['GET', 'POST'])
def student_login():
    return login_as('user')


@main_bp.route('/api/auth/login', methods=['POST'])
def api_login():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'Body login harus berupa JSON object.'}), 400

    username = data.get('username')
    password = data.get('password')
    login_role = data.get('role')
    if (
        not isinstance(username, str)
        or not username.strip()
        or not isinstance(password, str)
        or not password
    ):
        return jsonify({'error': 'Username dan password wajib diisi.'}), 400
    if login_role not in ('admin', 'user'):
        return jsonify({'error': 'Role harus admin atau user.'}), 400
    username = username.strip()

    if login_role == 'admin':
        connection = get_db_connection(dict_cursor=True)
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT username, password FROM admin WHERE username = %s",
                    (username,)
                )
                admin = cursor.fetchone()
        finally:
            connection.close()
        if admin and verify_password(admin['password'], password):
            return create_api_login_response(
                admin['username'],
                admin['username'],
                admin['username'],
                'admin'
            )

    ensure_auth_schema()
    connection = get_db_connection(dict_cursor=True)
    try:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT id_pengguna, nama, username, password_hash, peran "
                "FROM pengguna WHERE username = %s",
                (username,)
            )
            user = cursor.fetchone()
    finally:
        connection.close()

    if (
        user
        and user['peran'] == login_role
        and verify_password(user['password_hash'], password)
    ):
        return create_api_login_response(
            user['id_pengguna'],
            user['nama'],
            user['username'],
            user['peran']
        )

    return jsonify({'error': 'Username atau password tidak cocok.'}), 401


@main_bp.route('/register', methods=['GET', 'POST'])
def register():
    if has_current_user():
        return redirect(url_for('main.dashboard'))
    if request.method == 'POST':
        name = request.form.get('nama', '').strip()
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        if not name or len(name) > 120 or len(username) < 3 or len(username) > 80 or len(password) < 8:
            flash('Isi nama dan username dengan benar. Kata sandi minimal 8 karakter.', 'error')
            return render_template('auth.html', mode='register')

        ensure_auth_schema()
        connection = get_db_connection()
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    "INSERT INTO pengguna (nama, username, password_hash, peran) VALUES (%s, %s, %s, 'user')",
                    (name, username, generate_password_hash(password))
                )
            connection.commit()
        except pymysql.err.IntegrityError:
            connection.rollback()
            flash('Username sudah digunakan. Silakan pilih username lain.', 'error')
            return render_template('auth.html', mode='register')
        finally:
            connection.close()
        flash('Akun berhasil dibuat. Silakan masuk.', 'success')
        return redirect(url_for('main.student_login'))
    return render_template('auth.html', mode='register')


@main_bp.route('/logout', methods=['POST'])
@login_required
def logout():
    session.clear()
    flash('Kamu sudah keluar dari akun.', 'success')
    response = redirect(url_for('main.login'))
    unset_jwt_cookies(response)
    return response


@main_bp.route('/dashboard')
@login_required
def dashboard():
    return render_template('dashboard.html')


# barang
@main_bp.route('/api/barang', methods=['GET'])
def get_barang():
    try:
        claims = get_optional_jwt_claims()
        is_admin = claims.get('role') == 'admin'
        viewer_id = claims.get('user_id')
        lost_reporter_name = 'up.nama AS nama_pelapor' if is_admin else 'NULL AS nama_pelapor'
        found_reporter_name = 'uf.nama AS nama_pelapor' if is_admin else 'NULL AS nama_pelapor'
        paired_reporter_name = 'ul.nama AS nama_pelapor_pasangan' if is_admin else 'NULL AS nama_pelapor_pasangan'
        lost_contact_fields = (
            'h.nomor_hp AS nomor_hp, NULL AS nomor_hp_pasangan'
            if is_admin else 'NULL AS nomor_hp, NULL AS nomor_hp_pasangan'
        )
        found_contact_fields = (
            'd.nomor_hp AS nomor_hp, h.nomor_hp AS nomor_hp_pasangan'
            if is_admin else 'NULL AS nomor_hp, NULL AS nomor_hp_pasangan'
        )
        lost_user_join = 'LEFT JOIN pengguna AS up ON up.id_pengguna = h.id_pelapor' if is_admin else ''
        found_user_join = 'LEFT JOIN pengguna AS uf ON uf.id_pengguna = d.id_pelapor' if is_admin else ''
        paired_user_join = 'LEFT JOIN pengguna AS ul ON ul.id_pengguna = h.id_pelapor' if is_admin else ''
        connection = get_db_connection(dict_cursor=True)
        with connection.cursor() as cursor:
            cursor.execute(f"""
                SELECT h.id_barang, h.jenis_laporan, h.nama_barang, h.deskripsi,
                       h.lokasi, h.tanggal_kejadian, h.foto, h.status,
                       h.perlu_verifikasi, h.sudah_diverifikasi,
                       'barang_hilang' AS sumber_tabel, NULL AS id_barang_hilang,
                       h.id_pelapor, NULL AS id_pelapor_pasangan, {lost_reporter_name},
                       NULL AS nama_pelapor_pasangan, {lost_contact_fields},
                       NULL AS id_barang_pasangan, NULL AS jenis_laporan_pasangan,
                       NULL AS nama_barang_pasangan, NULL AS deskripsi_pasangan,
                       NULL AS lokasi_pasangan, NULL AS tanggal_kejadian_pasangan,
                       NULL AS status_pasangan
                FROM barang_hilang AS h
                {lost_user_join}
                WHERE NOT EXISTS (
                    SELECT 1 FROM barang_ditemukan AS d
                    WHERE d.id_barang_hilang = h.id_barang
                )
                UNION ALL
                SELECT d.id_barang, d.jenis_laporan, d.nama_barang, d.deskripsi,
                       d.lokasi, d.tanggal_kejadian, d.foto, d.status,
                       IF(d.perlu_verifikasi OR COALESCE(h.perlu_verifikasi, 0), 1, 0) AS perlu_verifikasi,
                       IF(
                           (d.perlu_verifikasi AND NOT d.sudah_diverifikasi)
                           OR (COALESCE(h.perlu_verifikasi, 0) AND NOT COALESCE(h.sudah_diverifikasi, 0)),
                           0, 1
                       ) AS sudah_diverifikasi,
                       'barang_ditemukan' AS sumber_tabel, d.id_barang_hilang,
                       d.id_pelapor, h.id_pelapor AS id_pelapor_pasangan, {found_reporter_name},
                       {paired_reporter_name}, {found_contact_fields},
                       h.id_barang AS id_barang_pasangan,
                       h.jenis_laporan AS jenis_laporan_pasangan,
                       h.nama_barang AS nama_barang_pasangan,
                       h.deskripsi AS deskripsi_pasangan,
                       h.lokasi AS lokasi_pasangan,
                       h.tanggal_kejadian AS tanggal_kejadian_pasangan,
                       h.status AS status_pasangan
                FROM barang_ditemukan AS d
                LEFT JOIN barang_hilang AS h ON h.id_barang = d.id_barang_hilang
                {found_user_join}
                {paired_user_join}
            """)
            barang = cursor.fetchall()
        for item in barang:
            tanggal = item.get('tanggal_kejadian')
            if hasattr(tanggal, 'isoformat'):
                item['tanggal_kejadian'] = tanggal.isoformat()
            paired_date = item.get('tanggal_kejadian_pasangan')
            if hasattr(paired_date, 'isoformat'):
                item['tanggal_kejadian_pasangan'] = paired_date.isoformat()
            if item.get('id_barang_pasangan') is not None:
                item['barang_pasangan'] = {
                    'id_barang': item['id_barang_pasangan'],
                    'jenis_laporan': item['jenis_laporan_pasangan'],
                    'nama_barang': item['nama_barang_pasangan'],
                    'deskripsi': item['deskripsi_pasangan'],
                    'lokasi': item['lokasi_pasangan'],
                    'tanggal_kejadian': item['tanggal_kejadian_pasangan'],
                    'status': item['status_pasangan'],
                }
            else:
                item['barang_pasangan'] = None
            for field in (
                'id_barang_pasangan',
                'jenis_laporan_pasangan',
                'nama_barang_pasangan',
                'deskripsi_pasangan',
                'lokasi_pasangan',
                'tanggal_kejadian_pasangan',
                'status_pasangan',
            ):
                item.pop(field, None)
            owner_id = item.pop('id_pelapor', None)
            paired_owner_id = item.pop('id_pelapor_pasangan', None)
            if not is_admin:
                item.pop('nama_pelapor', None)
                item.pop('nama_pelapor_pasangan', None)
                item.pop('nomor_hp', None)
                item.pop('nomor_hp_pasangan', None)
            can_view_photo = (
                is_admin
                or (
                    viewer_id is not None
                    and viewer_id in (owner_id, paired_owner_id)
                )
            )
            table_name = item['sumber_tabel']
            item['foto_pasangan'] = None
            if item.get('foto') and can_view_photo:
                item['foto'] = url_for(
                    'main.report_photo',
                    table_name=table_name,
                    id=item['id_barang']
                )
                if table_name == 'barang_ditemukan' and item['id_barang_hilang'] is not None:
                    item['foto_pasangan'] = url_for(
                        'main.report_photo',
                        table_name='barang_hilang',
                        id=item['id_barang_hilang']
                    )
            else:
                item['foto'] = None
        connection.close()
        return jsonify(barang), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@main_bp.route('/api/barang/saya', methods=['GET'])
@login_required
def get_my_barang():
    claims = get_jwt()
    if claims.get('role') != 'user':
        return jsonify({"error": "Akses hanya untuk akun mahasiswa."}), 403

    jenis_laporan = request.args.get('jenis_laporan')
    table_name = {
        'Hilang': 'barang_hilang',
        'Ditemukan': 'barang_ditemukan',
    }.get(jenis_laporan)
    if table_name is None:
        return jsonify({"error": "Jenis laporan tidak valid."}), 400

    connection = None
    try:
        connection = get_db_connection(dict_cursor=True)
        with connection.cursor() as cursor:
            if table_name == 'barang_hilang':
                cursor.execute(
                    "SELECT id_barang, jenis_laporan, nama_barang, deskripsi, lokasi, "
                    "tanggal_kejadian, foto, status, perlu_verifikasi, sudah_diverifikasi "
                    "FROM barang_hilang WHERE id_pelapor=%s ORDER BY id_barang DESC",
                    (claims['user_id'],)
                )
            else:
                cursor.execute(
                    "SELECT id_barang, jenis_laporan, nama_barang, deskripsi, lokasi, "
                    "tanggal_kejadian, foto, status, perlu_verifikasi, sudah_diverifikasi, id_barang_hilang "
                    "FROM barang_ditemukan WHERE id_pelapor=%s ORDER BY id_barang DESC",
                    (claims['user_id'],)
                )
            reports = cursor.fetchall()
            for report in reports:
                report['sumber_tabel'] = table_name
                tanggal = report.get('tanggal_kejadian')
                if hasattr(tanggal, 'isoformat'):
                    report['tanggal_kejadian'] = tanggal.isoformat()
                if report.get('foto'):
                    report['foto'] = url_for(
                        'main.report_photo',
                        table_name=table_name,
                        id=report['id_barang']
                    )
                report['foto_pasangan'] = None
                if table_name == 'barang_hilang':
                    cursor.execute(
                        "SELECT id_barang FROM barang_ditemukan WHERE id_barang_hilang=%s",
                        (report['id_barang'],)
                    )
                    paired_report = cursor.fetchone()
                    if paired_report:
                        report['foto_pasangan'] = url_for(
                            'main.report_photo',
                            table_name='barang_ditemukan',
                            id=paired_report['id_barang']
                        )
                elif report.get('id_barang_hilang') is not None:
                    report['foto_pasangan'] = url_for(
                        'main.report_photo',
                        table_name='barang_hilang',
                        id=report['id_barang_hilang']
                    )
        return jsonify(reports), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    finally:
        if connection is not None:
            connection.close()


@main_bp.route('/api/barang/<string:table_name>/<int:id>/foto', methods=['GET'])
@login_required
def report_photo(table_name, id):
    if table_name not in ('barang_hilang', 'barang_ditemukan'):
        return jsonify({"error": "Laporan tidak ditemukan."}), 404
    claims = get_jwt()

    connection = None
    try:
        connection = get_db_connection(dict_cursor=True)
        with connection.cursor() as cursor:
            if table_name == 'barang_hilang':
                cursor.execute(
                    "SELECT id_pelapor, foto FROM barang_hilang WHERE id_barang=%s",
                    (id,)
                )
            else:
                cursor.execute(
                    "SELECT id_pelapor, foto, id_barang_hilang "
                    "FROM barang_ditemukan WHERE id_barang=%s",
                    (id,)
                )
            report = cursor.fetchone()
            if report is None:
                return jsonify({"error": "Laporan tidak ditemukan."}), 404

            can_view_photo = (
                claims.get('role') == 'admin'
                or claims.get('user_id') == report['id_pelapor']
            )
            if not can_view_photo and table_name == 'barang_hilang':
                cursor.execute(
                    "SELECT id_pelapor FROM barang_ditemukan WHERE id_barang_hilang=%s",
                    (id,)
                )
                paired_report = cursor.fetchone()
                can_view_photo = bool(
                    paired_report and claims.get('user_id') == paired_report['id_pelapor']
                )
            elif (
                not can_view_photo
                and table_name == 'barang_ditemukan'
                and report['id_barang_hilang'] is not None
            ):
                cursor.execute(
                    "SELECT id_pelapor FROM barang_hilang WHERE id_barang=%s",
                    (report['id_barang_hilang'],)
                )
                paired_report = cursor.fetchone()
                can_view_photo = bool(
                    paired_report and claims.get('user_id') == paired_report['id_pelapor']
                )
            photo = report['foto']
    finally:
        if connection is not None:
            connection.close()

    if not can_view_photo:
        return jsonify({"error": "Foto ini hanya tersedia bagi pelapor, pasangan laporan, dan admin."}), 403
    if not photo:
        return jsonify({"error": "Foto laporan tidak tersedia."}), 404

    parsed_photo = urlsplit(photo)
    if parsed_photo.scheme in ('http', 'https') and parsed_photo.netloc:
        response = redirect(photo)
        response.headers['Cache-Control'] = 'private, no-store'
        return response
    filename = os.path.basename(parsed_photo.path or photo)
    if photo.startswith('private:'):
        filename = os.path.basename(photo.partition(':')[2])
        photo_folder = current_app.config['UPLOAD_FOLDER']
        if not os.path.isfile(os.path.join(photo_folder, filename)):
            return jsonify({"error": "File foto tidak ditemukan."}), 404
        response = send_from_directory(photo_folder, filename)
        response.headers['Cache-Control'] = 'private, no-store'
        return response

    legacy_photo_folder = os.path.join(current_app.static_folder, 'uploads')
    if not os.path.isfile(os.path.join(legacy_photo_folder, filename)):
        return jsonify({"error": "File foto tidak ditemukan."}), 404
    response = send_from_directory(legacy_photo_folder, filename)
    response.headers['Cache-Control'] = 'private, no-store'
    return response


@main_bp.route('/api/barang', methods=['POST'])
@user_required
def add_barang():
    data = request.form if request.mimetype == 'multipart/form-data' else request.get_json(silent=True) or {}
    uploaded_photo = request.files.get('foto')
    jenis_laporan = data.get('jenis_laporan')
    table_name = {
        'Hilang': 'barang_hilang',
        'Ditemukan': 'barang_ditemukan',
    }.get(jenis_laporan)
    nama_barang = data.get('nama_barang')
    deskripsi = data.get('deskripsi')
    lokasi = data.get('lokasi')
    tanggal_kejadian = data.get('tanggal_kejadian')
    raw_nomor_hp = data.get('nomor_hp')
    foto = data.get('foto')
    status = data.get('status')
    raw_perlu_verifikasi = data.get('perlu_verifikasi', False)
    perlu_verifikasi = raw_perlu_verifikasi in (True, 1, '1', 'true', 'on', 'yes')
    detail_verifikasi = data.get('detail_verifikasi', '')
    has_uploaded_photo = bool(uploaded_photo and uploaded_photo.filename)

    if table_name is None:
        return jsonify({"error": "Jenis laporan tidak valid."}), 400
    if not isinstance(raw_nomor_hp, str) or len(raw_nomor_hp) > 30:
        return jsonify({"error": "Nomor HP wajib diisi dengan format yang valid."}), 400
    nomor_hp = re.sub(r'[\s().-]+', '', raw_nomor_hp)
    if not re.fullmatch(r'\+?\d{9,15}', nomor_hp):
        return jsonify({"error": "Nomor HP harus berisi 9–15 digit, boleh diawali +."}), 400
    if not isinstance(detail_verifikasi, str):
        return jsonify({"error": "Detail verifikasi tidak valid."}), 400
    detail_verifikasi = detail_verifikasi.strip()
    if perlu_verifikasi and not detail_verifikasi:
        return jsonify({"error": "Isi detail bukti kepemilikan untuk barang sensitif."}), 400
    if len(detail_verifikasi) > 500:
        return jsonify({"error": "Detail verifikasi maksimal 500 karakter."}), 400
    if not perlu_verifikasi:
        detail_verifikasi = None
    if not nama_barang or not deskripsi or not jenis_laporan or not (foto or has_uploaded_photo) or not lokasi or not tanggal_kejadian or not status:
        return jsonify({"error": "Semua field wajib diisi!"}), 400

    saved_photo_path = None
    connection = None
    try:
        if has_uploaded_photo:
            foto, saved_photo_path = save_report_photo(uploaded_photo)
        connection = pymysql.connect(
            host=current_app.config['DB_HOST'],
            user=current_app.config['DB_USER'],
            password=current_app.config['DB_PASSWORD'],
            database=current_app.config['DB_NAME']
        )
        with connection.cursor() as cursor:
            sql = f"INSERT INTO `{table_name}` (jenis_laporan, nama_barang, deskripsi, lokasi, tanggal_kejadian, foto, status, perlu_verifikasi, detail_verifikasi, id_pelapor, nomor_hp) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)"
            cursor.execute(
                sql,
                (
                    jenis_laporan, nama_barang, deskripsi, lokasi, tanggal_kejadian,
                    foto, status, perlu_verifikasi, detail_verifikasi, get_jwt()['user_id'], nomor_hp
                )
            )
            connection.commit()
        return jsonify({"message": "Laporan berhasil ditambahkan!"}), 201
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        if saved_photo_path:
            try:
                os.remove(saved_photo_path)
            except FileNotFoundError:
                pass
            except OSError:
                current_app.logger.exception('Gagal menghapus foto laporan setelah penyimpanan gagal.')
        return jsonify({"error": str(e)}), 500
    finally:
        if connection is not None:
            connection.close()

@main_bp.route('/api/barang/<string:table_name>/<int:id>', methods=['PUT'])
@admin_required
def update_barang(table_name, id):
    if table_name not in ('barang_hilang', 'barang_ditemukan'):
        return jsonify({"error": "Tabel laporan tidak valid."}), 404

    data = request.get_json(silent=True) or {}
    status = data.get('status')
    if not isinstance(status, str) or not status.strip():
        return jsonify({"error": "Status laporan tidak valid."}), 400

    connection = None
    try:
        connection = get_db_connection(dict_cursor=True)
        with connection.cursor() as cursor:
            if status == 'Diklaim':
                verification_columns = "perlu_verifikasi, detail_verifikasi, sudah_diverifikasi"
                if table_name == 'barang_ditemukan':
                    verification_columns += ", id_barang_hilang"
                cursor.execute(
                    f"SELECT {verification_columns} FROM `{table_name}` WHERE id_barang=%s",
                    (id,)
                )
                report = cursor.fetchone()
                if report is None:
                    return jsonify({"error": "Laporan tidak ditemukan."}), 404
                related_reports = [report]
                if table_name == 'barang_hilang':
                    cursor.execute(
                        "SELECT perlu_verifikasi, detail_verifikasi, sudah_diverifikasi "
                        "FROM barang_ditemukan WHERE id_barang_hilang=%s",
                        (id,)
                    )
                    related_reports.extend(cursor.fetchall())
                elif report['id_barang_hilang'] is not None:
                    cursor.execute(
                        "SELECT perlu_verifikasi, detail_verifikasi, sudah_diverifikasi "
                        "FROM barang_hilang WHERE id_barang=%s",
                        (report['id_barang_hilang'],)
                    )
                    paired_report = cursor.fetchone()
                    if paired_report:
                        related_reports.append(paired_report)
                if any(
                    item['perlu_verifikasi']
                    and (not item['sudah_diverifikasi'] or not item['detail_verifikasi'])
                    for item in related_reports
                ):
                    return jsonify({"error": "Verifikasi bukti kepemilikan barang sensitif sebelum menandai Diklaim."}), 409

            if table_name == 'barang_hilang' and status == 'Ditemukan':
                cursor.execute(
                    "SELECT id_barang FROM barang_ditemukan WHERE id_barang_hilang = %s",
                    (id,)
                )
                linked_report = cursor.fetchone()
                if linked_report is None:
                    return jsonify({"error": "Pasangkan laporan dengan barang temuan terlebih dahulu."}), 409
                cursor.execute("UPDATE barang_hilang SET status=%s WHERE id_barang=%s", (status, id))
            else:
                cursor.execute(
                    f"UPDATE `{table_name}` SET status=%s WHERE id_barang=%s",
                    (status, id)
                )
            connection.commit()
        return jsonify({"message": "Laporan berhasil diperbarui!"}), 200
    except Exception as e:
        if connection is not None:
            connection.rollback()
        return jsonify({"error": str(e)}), 500
    finally:
        if connection is not None:
            connection.close()


@main_bp.route('/api/barang/barang_hilang/<int:id>/pasangkan', methods=['PUT'])
@admin_required
def pair_barang_reports(id):
    data = request.get_json(silent=True) or {}
    found_id = data.get('id_barang_ditemukan')
    if not isinstance(found_id, int) or isinstance(found_id, bool) or found_id <= 0:
        return jsonify({"error": "ID laporan temuan tidak valid."}), 400

    connection = None
    try:
        connection = get_db_connection(dict_cursor=True)
        connection.begin()
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT id_barang FROM barang_hilang WHERE id_barang=%s FOR UPDATE",
                (id,)
            )
            lost_report = cursor.fetchone()
            if lost_report is None:
                connection.rollback()
                return jsonify({"error": "Laporan hilang tidak ditemukan."}), 404

            cursor.execute(
                "SELECT id_barang_hilang FROM barang_ditemukan WHERE id_barang=%s FOR UPDATE",
                (found_id,)
            )
            found_report = cursor.fetchone()
            if found_report is None:
                connection.rollback()
                return jsonify({"error": "Laporan temuan tidak ditemukan."}), 404
            if found_report['id_barang_hilang'] not in (None, id):
                connection.rollback()
                return jsonify({"error": "Laporan temuan sudah dipasangkan dengan laporan lain."}), 409

            cursor.execute(
                "SELECT id_barang FROM barang_ditemukan WHERE id_barang_hilang=%s FOR UPDATE",
                (id,)
            )
            existing_pair = cursor.fetchone()
            if existing_pair is not None and existing_pair['id_barang'] != found_id:
                connection.rollback()
                return jsonify({"error": "Laporan hilang sudah dipasangkan dengan laporan temuan lain."}), 409

            cursor.execute(
                "UPDATE barang_ditemukan SET id_barang_hilang=%s WHERE id_barang=%s",
                (id, found_id)
            )
            cursor.execute(
                "UPDATE barang_hilang SET status='Ditemukan' WHERE id_barang=%s",
                (id,)
            )
        connection.commit()
        return jsonify({"message": "Laporan berhasil dipasangkan."}), 200
    except Exception as e:
        if connection is not None:
            connection.rollback()
        return jsonify({"error": str(e)}), 500
    finally:
        if connection is not None:
            connection.close()


@main_bp.route('/api/barang/<string:table_name>/<int:id>/verifikasi', methods=['GET', 'PUT'])
@admin_required
def verify_barang(table_name, id):
    if table_name not in ('barang_hilang', 'barang_ditemukan'):
        return jsonify({"error": "Tabel laporan tidak valid."}), 404

    if request.method == 'GET':
        connection = get_db_connection(dict_cursor=True)
        try:
            with connection.cursor() as cursor:
                verification_columns = "perlu_verifikasi, detail_verifikasi, sudah_diverifikasi"
                if table_name == 'barang_ditemukan':
                    verification_columns += ", id_barang_hilang"
                cursor.execute(
                    f"SELECT {verification_columns} FROM `{table_name}` WHERE id_barang=%s",
                    (id,)
                )
                report = cursor.fetchone()
            if report is None:
                return jsonify({"error": "Laporan tidak ditemukan."}), 404
            paired_report = None
            with connection.cursor() as cursor:
                if table_name == 'barang_hilang':
                    cursor.execute(
                        "SELECT perlu_verifikasi, detail_verifikasi, sudah_diverifikasi "
                        "FROM barang_ditemukan WHERE id_barang_hilang=%s",
                        (id,)
                    )
                    paired_report = cursor.fetchone()
                elif report['id_barang_hilang'] is not None:
                    cursor.execute(
                        "SELECT perlu_verifikasi, detail_verifikasi, sudah_diverifikasi "
                        "FROM barang_hilang WHERE id_barang=%s",
                        (report['id_barang_hilang'],)
                    )
                    paired_report = cursor.fetchone()
            related_reports = [report] + ([paired_report] if paired_report else [])
            return jsonify({
                'perlu_verifikasi': any(item['perlu_verifikasi'] for item in related_reports),
                'sudah_diverifikasi': all(
                    not item['perlu_verifikasi'] or item['sudah_diverifikasi']
                    for item in related_reports
                ),
                'detail_verifikasi': report['detail_verifikasi'],
                'detail_verifikasi_pasangan': (
                    paired_report['detail_verifikasi'] if paired_report else None
                )
            }), 200
        finally:
            connection.close()

    data = request.get_json(silent=True) or {}
    if data.get('terverifikasi') is not True:
        return jsonify({"error": "Konfirmasi verifikasi tidak valid."}), 400

    connection = None
    try:
        connection = get_db_connection(dict_cursor=True)
        connection.begin()
        with connection.cursor() as cursor:
            verification_columns = "perlu_verifikasi, detail_verifikasi"
            if table_name == 'barang_ditemukan':
                verification_columns += ", id_barang_hilang"
            cursor.execute(
                f"SELECT {verification_columns} FROM `{table_name}` "
                "WHERE id_barang=%s FOR UPDATE",
                (id,)
            )
            report = cursor.fetchone()
            if report is None:
                connection.rollback()
                return jsonify({"error": "Laporan tidak ditemukan."}), 404
            paired_report = None
            if table_name == 'barang_hilang':
                cursor.execute(
                    "SELECT perlu_verifikasi, detail_verifikasi FROM barang_ditemukan "
                    "WHERE id_barang_hilang=%s FOR UPDATE",
                    (id,)
                )
                paired_report = cursor.fetchone()
            elif report['id_barang_hilang'] is not None:
                cursor.execute(
                    "SELECT perlu_verifikasi, detail_verifikasi FROM barang_hilang "
                    "WHERE id_barang=%s FOR UPDATE",
                    (report['id_barang_hilang'],)
                )
                paired_report = cursor.fetchone()
            related_reports = [report] + ([paired_report] if paired_report else [])
            if not any(item['perlu_verifikasi'] for item in related_reports) or any(
                item['perlu_verifikasi'] and not item['detail_verifikasi']
                for item in related_reports
            ):
                connection.rollback()
                return jsonify({"error": "Laporan ini tidak memiliki detail verifikasi lengkap."}), 400

            cursor.execute(
                f"UPDATE `{table_name}` SET sudah_diverifikasi=1 WHERE id_barang=%s",
                (id,)
            )
            if table_name == 'barang_hilang':
                cursor.execute(
                    "UPDATE barang_ditemukan SET sudah_diverifikasi=1 WHERE id_barang_hilang=%s",
                    (id,)
                )
            elif report['id_barang_hilang'] is not None:
                cursor.execute(
                    "UPDATE barang_hilang SET sudah_diverifikasi=1 WHERE id_barang=%s",
                    (report['id_barang_hilang'],)
                )
        connection.commit()
        return jsonify({"message": "Barang berhasil diverifikasi."}), 200
    except Exception as e:
        if connection is not None:
            connection.rollback()
        return jsonify({"error": str(e)}), 500
    finally:
        if connection is not None:
            connection.close()


@main_bp.route('/api/barang/<string:table_name>/<int:id>', methods=['DELETE'])
@admin_required
def delete_barang(table_name, id):
    if table_name not in ('barang_hilang', 'barang_ditemukan'):
        return jsonify({"error": "Tabel laporan tidak valid."}), 404

    connection = None
    try:
        connection = get_db_connection(dict_cursor=True)
        with connection.cursor() as cursor:
            if table_name == 'barang_ditemukan':
                cursor.execute(
                    "SELECT id_barang_hilang FROM barang_ditemukan WHERE id_barang=%s",
                    (id,)
                )
                found_report = cursor.fetchone()
                if found_report is None:
                    return jsonify({"error": "Laporan tidak ditemukan."}), 404
                if found_report['id_barang_hilang'] is not None:
                    cursor.execute(
                        "UPDATE barang_hilang SET status='Belum ditemukan' WHERE id_barang=%s",
                        (found_report['id_barang_hilang'],)
                    )
                cursor.execute(
                    "DELETE FROM barang_ditemukan WHERE id_barang=%s",
                    (id,)
                )
            else:
                cursor.execute(
                    "UPDATE barang_ditemukan SET id_barang_hilang=NULL WHERE id_barang_hilang=%s",
                    (id,)
                )
                cursor.execute(
                    "DELETE FROM barang_hilang WHERE id_barang=%s",
                    (id,)
                )
            connection.commit()
        return jsonify({"message": "Laporan berhasil dihapus!"}), 200
    except Exception as e:
        if connection is not None:
            connection.rollback()
        return jsonify({"error": str(e)}), 500
    finally:
        if connection is not None:
            connection.close()