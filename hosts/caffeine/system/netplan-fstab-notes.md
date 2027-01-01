# Dual-NIC Netplan & XFS Storage Notes (`caffeine`)

This file documents `caffeine`'s dual-NIC network layout and XFS mount configuration for disaster recovery rebuilds. Private LAN/PoE subnets, static IPs, and MAC addresses are stored in `secrets.sops.yaml` (referenced via `topology.yaml`) rather than here.

## Dual-NIC Network Layout (`/etc/netplan/50-cloud-init.yaml`)

`caffeine` uses two Realtek RTL8111/8168 GbE interfaces (with onboard Intel Wi-Fi `wlp173s0` left down/unused):

| Interface | Role | Addressing | Vault Reference |
| :--- | :--- | :--- | :--- |
| `eth_router` | Main LAN & default route | DHCP (router reservation) on main LAN subnet via gateway | `hosts.caffeine.lan_ip`, `hosts.caffeine.mac`, `network.lan_subnet`, `network.gateway_ip` |
| `eth_poe` | Isolated PoE camera switch uplink | Static IP on dedicated PoE subnet (no default gateway) | `hosts.caffeine.poe_ip`, `hosts.caffeine.poe_subnet` |
| `wlp173s0` | Onboard Intel AX200 Wi-Fi | Disabled / unused | — |

Ensure `/etc/netplan/50-cloud-init.yaml` is owned `root:root` with mode `0600`, then apply with `sudo netplan apply`.

## Block Devices & `/etc/fstab` XFS Mounts

| Device | Hardware | Size | Partition / LV | Filesystem | Mount Point | Mount Options | Dump / Pass |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `/dev/nvme0n1` | Lexar NM610 PRO NVMe (OS) | 476.9 GiB | `nvme0n1p1` | `vfat` | `/boot/efi` | `defaults` | `0 1` |
| `/dev/nvme0n1` | Lexar NM610 PRO NVMe (OS) | 476.9 GiB | `nvme0n1p2` | `ext4` | `/boot` | `defaults` | `0 1` |
| `/dev/nvme0n1` | Lexar NM610 PRO NVMe (OS) | 476.9 GiB | `ubuntu--vg-ubuntu--lv` (LVM on `nvme0n1p3`) | `ext4` | `/` | `defaults` | `0 1` |
| `/swap.img` | Swap file | 4 GiB | — | `swap` | `none` | `sw` | `0 0` |
| `/dev/nvme1n1` | Samsung SSD 980 1 TB NVMe (NVR cache/config) | 931.5 GiB | `nvme1n1p1` | `xfs` | `/mnt/nvr_cache` | `defaults,noatime,nofail,x-systemd.device-timeout=10` | `0 2` |
| `/dev/sda` | WD Purple Pro 12 TB (`WDC WD122PURP-85CCFY0`) in Sabrent USB 3.0 enclosure (JMicron `152d:a578`) | 10.9 TiB | `sda1` | `xfs` | `/mnt/nvr_storage` | `defaults,noatime,nofail,x-systemd.device-timeout=10` | `0 2` |

### Rebuild Notes

1. Install `hosts/caffeine/system/disable-uas.conf` -> `/etc/modprobe.d/disable-uas.conf` (`root:root`, `0644`), run `sudo update-initramfs -u`, and reboot so the JMicron USB enclosure (`152d:a578`) operates reliably without UAS disconnects.
2. Identify the XFS partition UUIDs with `sudo blkid /dev/nvme1n1p1 /dev/sda1`, create mount points (`sudo mkdir -p /mnt/nvr_cache /mnt/nvr_storage`), and add both entries to `/etc/fstab`:
   ```fstab
   UUID="<nvr-cache-xfs-uuid>"   /mnt/nvr_cache   xfs  defaults,noatime,nofail,x-systemd.device-timeout=10  0  2
   UUID="<nvr-storage-xfs-uuid>" /mnt/nvr_storage xfs  defaults,noatime,nofail,x-systemd.device-timeout=10  0  2
   ```
3. Mount with `sudo mount -a` and verify `~/nvr/docker-compose.yml` bind mounts (`/mnt/nvr_cache/config:/config` and `/mnt/nvr_storage:/media/frigate`).
