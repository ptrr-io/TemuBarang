ALTER TABLE `barang_hilang`
  ADD UNIQUE KEY `uq_barang_hilang_id_pelapor` (`id_barang`, `id_pelapor`);

CREATE TABLE `verifikasi_barang_hilang` (
  `id_verifikasi` INT UNSIGNED NOT NULL AUTO_INCREMENT,
  `id_barang_hilang` INT UNSIGNED NOT NULL,
  `id_pemohon` INT NOT NULL,
  `detail_bukti` VARCHAR(500) NOT NULL,
  `status_verifikasi` ENUM('menunggu', 'disetujui', 'ditolak') NOT NULL DEFAULT 'menunggu',
  `catatan_admin` TEXT NULL,
  `dibuat_pada` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `diperiksa_pada` TIMESTAMP NULL DEFAULT NULL,
  PRIMARY KEY (`id_verifikasi`),
  KEY `idx_verifikasi_barang_hilang_status` (`id_barang_hilang`, `status_verifikasi`),
  KEY `idx_verifikasi_barang_hilang_pemohon` (`id_pemohon`),
  CONSTRAINT `fk_verifikasi_barang_hilang_laporan_pemohon`
    FOREIGN KEY (`id_barang_hilang`, `id_pemohon`)
    REFERENCES `barang_hilang` (`id_barang`, `id_pelapor`)
    ON DELETE CASCADE,
  CONSTRAINT `fk_verifikasi_barang_hilang_pemohon`
    FOREIGN KEY (`id_pemohon`)
    REFERENCES `pengguna` (`id_pengguna`)
    ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
