ALTER TABLE `barang_hilang`
  ADD COLUMN IF NOT EXISTS `id_pelapor` INT NULL;

ALTER TABLE `barang_ditemukan`
  ADD COLUMN IF NOT EXISTS `id_pelapor` INT NULL;
