# Storage & `/etc/fstab` Layout (`chlorine`)

This file documents `chlorine`'s block storage and mount layout for disaster recovery rebuilds (actual `/etc/fstab` is managed per-installation because partition UUIDs are disk-specific).

## Block Devices

| Device | Model | Size | Partition / LV | Filesystem | Mount Point | Options | Dump / Pass |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `/dev/nvme0n1` | Crucial P3 (`CT500P3SSD8`) | 465.8 GiB | `nvme0n1p1` | `vfat` | `/boot/efi` | `defaults` | `0 1` |
| `/dev/nvme0n1` | Crucial P3 (`CT500P3SSD8`) | 465.8 GiB | `nvme0n1p2` | `ext4` | `/boot` | `defaults` | `0 1` |
| `/dev/nvme0n1` | Crucial P3 (`CT500P3SSD8`) | 465.8 GiB | `ubuntu--vg-ubuntu--lv` (LVM on `nvme0n1p3`) | `ext4` | `/` | `defaults` | `0 1` |
| `/dev/sda` | Seagate Barracuda 8 TB (`ST8000DM004-2U91`) | 7.3 TiB | `sda1` | `ext4` | `/hdd` | `defaults` | `0 1` |
| `/swapfile` | Swap file | — | — | `swap` | `swap` | `sw` | `0 0` |

## Media Directory Layout under `/hdd`

The `/hdd` volume stores all media libraries bind-mounted by `~/arr/docker-compose.yml` and `~/jellyfin/docker-compose.yml`:
- `/hdd/media` -> Jellyfin `/media`
- `/hdd/movies` -> Radarr `/movies`, Bazarr `/movies`, Jellyfin `/movies`
- `/hdd/shows` -> Sonarr `/tv`, Bazarr `/tv`, Jellyfin `/shows`

## Rebuild `/etc/fstab` Entry for `/hdd`

Identify the data disk partition UUID with `sudo blkid /dev/sda1`, create the mount point (`sudo mkdir -p /hdd`), and add the persistent mount entry:

```fstab
/dev/disk/by-uuid/<hdd-ext4-uuid> /hdd ext4 defaults 0 1
```

Then mount with `sudo mount -a` and verify ownership (`1000:1000`) matches `PUID`/`PGID` in `common/docker/common.yml` and `hosts/chlorine/jellyfin/docker-compose.yml`.
