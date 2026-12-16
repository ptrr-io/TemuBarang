ALTER TABLE `barang_ditemukan`
  ADD COLUMN `id_barang_hilang` INT UNSIGNED NULL,
  ADD UNIQUE KEY `uq_barang_ditemukan_barang_hilang` (`id_barang_hilang`),
  ADD CONSTRAINT `fk_barang_ditemukan_barang_hilang`
    FOREIGN KEY (`id_barang_hilang`)
    REFERENCES `barang_hilang` (`id_barang`)
    ON DELETE CASCADE;
