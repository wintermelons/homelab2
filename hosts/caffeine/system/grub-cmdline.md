# GRUB Kernel Command-Line Flags (`caffeine`)

## Required Flags

Set `GRUB_CMDLINE_LINUX_DEFAULT` in `/etc/default/grub` to:

```ini
GRUB_CMDLINE_LINUX_DEFAULT="nvme_core.default_ps_max_latency_us=0 intel_idle.max_cstate=1"
GRUB_CMDLINE_LINUX=""
```

## Rationale

Applied to resolve recurring hard freezes and Intel `i915` GPU forcewake timeouts on the Beelink EQi12 (12th Gen Intel Core i3-1220P / Alder Lake-UP3) running continuous VAAPI + OpenVINO workloads:
- `intel_idle.max_cstate=1`: Prevents Alder Lake-P deep CPU package C-states that trigger `i915` GPU hangs under sustained media decode/inference.
- `nvme_core.default_ps_max_latency_us=0`: Disables NVMe Autonomous Power State Transitions (APST) on the DRAM-less NVMe drives (`Lexar NM610 PRO` root SSD and `Samsung SSD 980` NVR cache SSD) to prevent controller lockups on wake.

## Applying & Verifying

Requires interactive `sudo` on `caffeine` and a full reboot:

```bash
sudo update-grub
sudo reboot
```

After reboot, verify both flags appear in `/proc/cmdline`:

```bash
cat /proc/cmdline
```
