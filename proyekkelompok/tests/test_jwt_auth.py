import unittest
from datetime import timedelta
from unittest.mock import MagicMock, patch

from app import create_app


class JwtAuthTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app()
        self.app.config.update(
            TESTING=True,
            SECRET_KEY='test-session-secret',
            JWT_SECRET_KEY='test-jwt-secret-with-at-least-thirty-two-bytes',
            SESSION_COOKIE_SECURE=False,
            JWT_COOKIE_SECURE=False,
        )
        self.client = self.app.test_client()

    def _login_as_admin(self):
        cursor = MagicMock()
        cursor.__enter__.return_value = cursor
        cursor.fetchone.return_value = {
            'username': 'admin',
            'password': 'test-password-123',
        }
        connection = MagicMock()
        connection.cursor.return_value = cursor

        with self.client.session_transaction() as session:
            session['_csrf_token'] = 'test-csrf-token'

        with patch('app.routes.get_db_connection', return_value=connection):
            return self.client.post(
                '/login/admin',
                data={
                    'username': 'admin',
                    'password': 'test-password-123',
                    '_csrf_token': 'test-csrf-token',
                },
            )

    def test_protected_pages_and_apis_require_jwt(self):
        page_response = self.client.get('/dashboard')
        api_response = self.client.get('/api/barang/saya?jenis_laporan=Hilang')

        self.assertEqual(page_response.status_code, 302)
        self.assertEqual(page_response.headers['Location'], '/login')
        self.assertEqual(api_response.status_code, 401)

    def test_login_sets_httponly_cookie_and_logout_removes_it(self):
        login_response = self._login_as_admin()

        self.assertEqual(login_response.status_code, 302)
        jwt_cookies = [
            value for value in login_response.headers.getlist('Set-Cookie')
            if value.startswith('access_token_cookie=')
        ]
        self.assertEqual(len(jwt_cookies), 1)
        self.assertIn('HttpOnly', jwt_cookies[0])

        dashboard_response = self.client.get('/dashboard')
        self.assertEqual(dashboard_response.status_code, 200)

        with self.client.session_transaction() as session:
            csrf_token = session['_csrf_token']
        logout_response = self.client.post(
            '/logout',
            data={'_csrf_token': csrf_token},
        )

        self.assertEqual(logout_response.status_code, 302)
        cleared_cookie = next(
            value for value in logout_response.headers.getlist('Set-Cookie')
            if value.startswith('access_token_cookie=')
        )
        self.assertIn('access_token_cookie=;', cleared_cookie)
        self.assertIn('Expires=', cleared_cookie)
        self.assertIsNone(self.client.get_cookie('access_token_cookie'))
        self.assertEqual(self.client.get('/dashboard').status_code, 302)

    def test_jwt_role_and_csrf_are_enforced_for_api_mutations(self):
        self._login_as_admin()

        wrong_role_response = self.client.get(
            '/api/barang/saya?jenis_laporan=Hilang'
        )
        missing_csrf_response = self.client.put(
            '/api/barang/barang_hilang/1',
            json={'status': 'Ditemukan'},
        )

        self.assertEqual(wrong_role_response.status_code, 403)
        self.assertEqual(missing_csrf_response.status_code, 400)

    def test_user_claims_scope_reports_and_deny_admin_mutations(self):
        cursor = MagicMock()
        cursor.__enter__.return_value = cursor
        cursor.fetchone.return_value = {
            'id_pengguna': 42,
            'nama': 'Mahasiswa',
            'username': 'mahasiswa',
            'password_hash': 'test-password-123',
            'peran': 'user',
        }
        login_connection = MagicMock()
        login_connection.cursor.return_value = cursor

        with self.client.session_transaction() as session:
            session['_csrf_token'] = 'test-csrf-token'

        with patch('app.routes.ensure_auth_schema'), patch(
            'app.routes.get_db_connection',
            return_value=login_connection,
        ):
            login_response = self.client.post(
                '/login/mahasiswa',
                data={
                    'username': 'mahasiswa',
                    'password': 'test-password-123',
                    '_csrf_token': 'test-csrf-token',
                },
            )

        self.assertEqual(login_response.status_code, 302)

        report_cursor = MagicMock()
        report_cursor.__enter__.return_value = report_cursor
        report_cursor.fetchall.return_value = []
        report_connection = MagicMock()
        report_connection.cursor.return_value = report_cursor
        with patch(
            'app.routes.get_db_connection',
            return_value=report_connection,
        ):
            reports_response = self.client.get(
                '/api/barang/saya?jenis_laporan=Hilang'
            )
        admin_mutation_response = self.client.put(
            '/api/barang/barang_hilang/1',
            json={'status': 'Ditemukan'},
        )

        self.assertEqual(reports_response.status_code, 200)
        self.assertEqual(report_cursor.execute.call_args[0][1], (42,))
        self.assertEqual(admin_mutation_response.status_code, 403)

    def test_public_report_includes_paired_report_details_without_contact_info(self):
        cursor = MagicMock()
        cursor.__enter__.return_value = cursor
        cursor.fetchall.return_value = [{
            'id_barang': 12,
            'jenis_laporan': 'Ditemukan',
            'nama_barang': 'Dompet',
            'deskripsi': 'Dompet cokelat',
            'lokasi': 'Perpustakaan',
            'tanggal_kejadian': '2026-12-10',
            'foto': None,
            'status': 'Menunggu pemilik',
            'perlu_verifikasi': 0,
            'sudah_diverifikasi': 0,
            'sumber_tabel': 'barang_ditemukan',
            'id_barang_hilang': 7,
            'id_pelapor': 20,
            'id_pelapor_pasangan': 21,
            'nama_pelapor': None,
            'nama_pelapor_pasangan': None,
            'nomor_hp': None,
            'nomor_hp_pasangan': None,
            'id_barang_pasangan': 7,
            'jenis_laporan_pasangan': 'Hilang',
            'nama_barang_pasangan': 'Dompet cokelat',
            'deskripsi_pasangan': 'Hilang di perpustakaan',
            'lokasi_pasangan': 'Perpustakaan',
            'tanggal_kejadian_pasangan': '2026-12-09',
            'status_pasangan': 'Ditemukan',
        }]
        connection = MagicMock()
        connection.cursor.return_value = cursor

        with patch('app.routes.get_db_connection', return_value=connection):
            response = self.client.get('/api/barang')

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json[0]['barang_pasangan'], {
            'id_barang': 7,
            'jenis_laporan': 'Hilang',
            'nama_barang': 'Dompet cokelat',
            'deskripsi': 'Hilang di perpustakaan',
            'lokasi': 'Perpustakaan',
            'tanggal_kejadian': '2026-12-09',
            'status': 'Ditemukan',
        })
        self.assertNotIn('nomor_hp', response.json[0])

    def test_api_login_returns_bearer_token_for_postman(self):
        user_cursor = MagicMock()
        user_cursor.__enter__.return_value = user_cursor
        user_cursor.fetchone.return_value = {
            'id_pengguna': 42,
            'nama': 'Mahasiswa',
            'username': 'mahasiswa',
            'password_hash': 'test-password-123',
            'peran': 'user',
        }
        login_connection = MagicMock()
        login_connection.cursor.return_value = user_cursor

        with patch('app.routes.ensure_auth_schema'), patch(
            'app.routes.get_db_connection',
            return_value=login_connection,
        ):
            login_response = self.client.post(
                '/api/auth/login',
                json={
                    'username': 'mahasiswa',
                    'password': 'test-password-123',
                    'role': 'user',
                },
            )

        self.assertEqual(login_response.status_code, 200)
        self.assertEqual(login_response.json['token_type'], 'Bearer')
        access_token = login_response.json['access_token']

        report_cursor = MagicMock()
        report_cursor.__enter__.return_value = report_cursor
        report_cursor.fetchall.return_value = []
        report_connection = MagicMock()
        report_connection.cursor.return_value = report_cursor
        bearer_headers = {'Authorization': f'Bearer {access_token}'}
        with patch(
            'app.routes.get_db_connection',
            return_value=report_connection,
        ):
            reports_response = self.client.get(
                '/api/barang/saya?jenis_laporan=Hilang',
                headers=bearer_headers,
            )
        create_report_response = self.client.post(
            '/api/barang',
            json={},
            headers=bearer_headers,
        )

        self.assertEqual(reports_response.status_code, 200)
        self.assertEqual(report_cursor.execute.call_args[0][1], (42,))
        self.assertEqual(create_report_response.status_code, 400)
        self.assertEqual(
            create_report_response.json['error'],
            'Jenis laporan tidak valid.',
        )

    def test_expired_cookie_allows_reauthentication_and_protected_redirect(self):
        self.app.config['JWT_ACCESS_TOKEN_EXPIRES'] = timedelta(seconds=-1)
        self._login_as_admin()

        login_page = self.client.get('/login/admin')
        protected_page = self.client.get('/dashboard')

        self.assertEqual(login_page.status_code, 200)
        self.assertEqual(protected_page.status_code, 302)
        self.assertEqual(protected_page.headers['Location'], '/login')
        self.assertIsNone(self.client.get_cookie('access_token_cookie'))


if __name__ == '__main__':
    unittest.main()
