# TemuBarang

## Hubungan tabel laporan

Laporan hilang disimpan di `barang_hilang`; laporan ditemukan disimpan di `barang_ditemukan`. Jalankan migrasi `001_link_barang_ditemukan.sql`, `002_verifikasi_barang_sensitif.sql`, `003_laporan_foto_privasi.sql`, `004_nomor_hp_laporan.sql`, lalu `005_verifikasi_pemilik_barang_hilang.sql` pada database `campuslost`. Migrasi terakhir membuat tabel `verifikasi_barang_hilang` untuk mencatat bukti dan status pemeriksaan klaim kepemilikan. Setiap permohonan terhubung ke laporan hilang dan akun pemohon; constraint gabungan memastikan akun tersebut adalah pelapor laporan. Penghapusan laporan atau akun terkait juga menghapus permohonannya. Admin memasangkan dua laporan yang cocok melalui tombol **Pasangkan** di dashboard; laporan temuan menyimpan ID laporan hilang asal.

Foto laporan disimpan di folder privat, bukan di static publik. Foto hanya dapat dibuka oleh pelapor, pelapor dari laporan pasangan setelah admin memasangkannya, atau admin. Nomor HP yang dicantumkan saat membuat laporan hanya ditampilkan di dashboard admin. Akun user memiliki dua tampilan dashboard: barang yang dicari dan barang yang ditemukan. Laporan lama tanpa ID pelapor hanya dapat dilihat fotonya oleh admin.

## Verifikasi barang sensitif

Jalankan sekali `migrations/002_verifikasi_barang_sensitif.sql` setelah migrasi pertama. Saat melaporkan barang sensitif seperti laptop, ponsel, atau tablet, centang **Barang sensitif** dan isi detail bukti kepemilikan yang hanya diketahui pemilik. Detail ini tidak disertakan pada daftar laporan publik dan hanya dapat dibuka admin.

Untuk memverifikasi klaim, admin membuka **Verifikasi** pada dashboard, lalu meminta calon pemilik menyebutkan ciri barang atau bukti kepemilikannya tanpa diberi petunjuk. Cocokkan jawaban itu dengan detail rahasia, barang fisik, dan bila tersedia bukti pembelian atau akun perangkat. Setelah semuanya cocok, admin dapat menandai status **Diklaim**. Aplikasi menolak status tersebut sebelum verifikasi admin selesai. Jangan meminta atau menyimpan PIN, kata sandi, IMEI, atau nomor seri lengkap; gunakan ciri fisik unik, aksesori, atau maksimal empat digit terakhir nomor seri.

## Login akun admin dari database

Halaman login dipisah untuk **Admin** dan **Mahasiswa**. Buka `/login/admin` untuk admin atau `/login/mahasiswa` untuk mahasiswa; `/login` menampilkan pilihan halaman.

Login Admin membaca akun dari tabel `admin` di database `campuslost`, dengan kolom `username` dan `password`. Tabel ini tidak memerlukan kolom role karena akun dari tabel admin otomatis mendapat role admin di aplikasi. Password boleh berupa teks biasa atau hash Werkzeug.

## Menyiapkan akun admin

Akun admin juga dapat dibuat otomatis dari konfigurasi server jika belum ada di tabel `pengguna`. Pendaftaran publik tetap hanya membuat akun mahasiswa. Di PowerShell, atur kredensial admin lalu jalankan aplikasi dari folder `proyekkelompok`:

```powershell
$env:ADMIN_USERNAME = "admin"
$env:ADMIN_PASSWORD = "ganti-dengan-password-kuat"
$env:ADMIN_NAME = "Administrator"
python run.py
```

Gunakan password minimal 8 karakter dan jangan bagikan atau simpan password produksi di repository. Pastikan database yang dikonfigurasi di `config.py` sudah tersedia.

Jika `ADMIN_USERNAME` dan `ADMIN_PASSWORD` diatur, aplikasi membuat akun admin di tabel `pengguna` saat halaman login digunakan dan akun tersebut belum ada. Admin hanya dapat mengubah status atau menghapus laporan. Pembuatan laporan tersedia untuk akun mahasiswa (`user`).

## Autentikasi JWT

Identitas dan role akun disimpan dalam access token JWT yang berlaku satu jam; belum ada refresh token, jadi pengguna perlu login lagi setelah kedaluwarsa. Login halaman web tetap mengirim JWT melalui cookie `HttpOnly` dengan `SameSite=Lax`. API juga menerima `Authorization: Bearer <access_token>`, dan endpoint login API mengembalikan token dalam JSON. Logout menghapus cookie browser, tetapi token Bearer yang sudah disalin tidak dapat dicabut server dan tetap berlaku sampai kedaluwarsa.

Session Flask hanya menyimpan token CSRF, bukan identitas atau role pengguna. Request web dan request API berbasis cookie yang mengubah data tetap harus mengirim token CSRF. Request API berbasis Bearer tidak memerlukan token CSRF karena kredensialnya dikirim eksplisit dalam header.

Untuk tes di Postman, kirim `POST http://127.0.0.1:5000/api/auth/login` dengan Body → raw → JSON:

```json
{
  "username": "<username>",
  "password": "<password>",
  "role": "user"
}
```

Isi `role` dengan `user` atau `admin`. Salin `access_token` dari respons JSON, lalu gunakan Authorization → Bearer Token pada request API berikutnya. Login admin dari API tetap menerima akun di tabel `admin` maupun akun admin di tabel `pengguna`.

Atur signing key yang stabil di environment sebelum menjalankan aplikasi. Jangan gunakan key contoh atau menyimpan key produksi di repository:

```powershell
$env:SECRET_KEY = "<random-secret-untuk-session>"
$env:JWT_SECRET_KEY = "<random-secret-untuk-jwt>"
$env:SESSION_COOKIE_SECURE = "true"
pip install -r requirements.txt
python run.py
```

Gunakan `SESSION_COOKIE_SECURE=true` hanya ketika aplikasi diakses melalui HTTPS; untuk pengembangan lokal dengan HTTP, biarkan tidak disetel. Jika key berubah atau tidak stabil setelah aplikasi restart, pengguna harus login kembali. Dependensi autentikasi JWT tercantum di `requirements.txt`.
