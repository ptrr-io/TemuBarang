ALTER TABLE `barang_hilang`
  ADD COLUMN IF NOT EXISTS `nomor_hp` VARCHAR(20) NULL;

ALTER TABLE `barang_ditemukan`
  ADD COLUMN IF NOT EXISTS `nomor_hp` VARCHAR(20) NULL;
