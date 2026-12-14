# Bare Metal Services

A bare metal server management and provisioning system that runs as a boot image (network boot through stormbootx, BMC virtual CD, USB). Provides a REST API, web dashboard, and CLI tools for hardware discovery, disk management, firmware updates, and IPMI configuration.

## Architecture

- **Go binary** serving two HTTP servers simultaneously:
  - **Port 80** - Web UI dashboard with auto-refresh (fixed); also serves the same API under `/api/` (e.g. `http://server1/api/disks`), so the UI's buttons are same-origin requests
  - **Port 8080** - JSON REST API (`PORT` environment variable overrides it; `init` does not set it)
- **Boot image** based on Alpine Linux with a custom init script, built as two goldens: a 4K GPT disk for network boot through stormbootx, and a hybrid BIOS+UEFI ISO for BMC virtual CD and USB
- Boots, discovers hardware, and exposes management interfaces over the network

The agent reads one runtime setting: `PORT` sets the JSON API listener
(default `8080`). The web UI and its `/api/` proxy always listen on port 80;
Dropbear listens on port 22. The boot `init` script does not set `PORT`.

## Quick Start

Built on fresh build VMs as two stormcentral **media goldens**, one
recipe invocation per golden. The retired dev host, server1, podman and
`make deploy` are not part of the build:

| Golden | Bytes | Used for |
|--------|-------|----------|
| `baremetalservices` | Hybrid ISO: ISOLINUX (BIOS) + GRUB (UEFI), MBR+GPT | BMC virtual CD, USB sticks; boot helper `iso` |
| `baremetalservices-maint` | GPT disk at **4096-byte blocks**, one ESP holding a unified kernel image as `\EFI\BOOT\BOOTX64.EFI` | Network boot through stormbootx at NIC speed; boot helper `img` |

On hardware, the -maint golden has been network-booted through stormbootx only on server1
(2026-10-10, #24: `testhost maint server1`, agent answered `/health`, `/system`,
`/boot/order`; `--off` restored its release). No other blade has booted it yet.

```bash
# Build and boot-test both images (from your checkout, after git push)
sc-build test/run.sh

# Request the goldens (stormcentral runs deploy/build-golden.sh on a build VM)
stormcentral component build baremetalservices --no-wait --url http://stormcentral.g8.lo
stormcentral component build baremetalservices-maint --no-wait --url http://stormcentral.g8.lo

# Run the agent locally for development (binding port 80 requires privilege)
make run
```

Both are boot helpers that ride with the BMC/IPMI role (`boothelper_with =
["stormipmi"]`, stormcentral#227): a release whose image carries stormipmi
lists them as optional rows, and minismbd shares them for BMC virtual media.

## REST API

No authentication, by design (owner's decision, #23/#25): the image is a
throwaway on each use, so no call carries a token or key, and anyone who can
reach the blade can wipe its disks or reflash its firmware. `GET /` lists every endpoint. Most API responses use this envelope (`data`, `message` and `error` are omitted when empty):
```json
{
  "status": "ok",
  "message": "...",
  "data": { ... }
}
```

`GET /bios/config` returns the raw SUM configuration file, not JSON.
Wipe errors use an `error` object with `device`, `step` and `message`.

### System Information

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/` | API documentation (lists all endpoints) |
| GET | `/health` | Health check |
| GET | `/system` | System info (hostname, CPU, cores, memory, network, uptime, kernel) |
| GET | `/asset` | Asset info (system manufacturer, serial, UUID, BIOS, chassis, baseboard) |
| GET | `/network` | Network interfaces with MAC, IP, speed, driver, firmware, model |
| GET | `/macs` | MAC addresses for eth0, eth1, and IPMI |
| GET | `/memory` | Memory DIMM details (locator, size, type, speed, manufacturer, part number, serial) |

### IPMI

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/ipmi` | IPMI info (IP, MAC, IP source, subnet, gateway, users) |
| POST | `/ipmi/reset` | Reset IPMI user 2 to ADMIN/ADMIN with full access, LAN to DHCP, then `mc reset cold` so it takes effect. This overwrites a configured BMC login with the factory one; the owner wants the configured login kept (#32, open) |

### Disk Management

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/disks` | List all disks with details (serial, firmware, SMART health, media type, temperature, power-on hours). NVMe `smart_health` is `PASSED` when the SMART log's `critical_warning` is 0, `FAILED` when any warning bit is set, and absent when it cannot be read (#39). The full SMART set as numbers (`smartctl -x -j`) is not exposed yet (#30). Each disk also shows `boot_device`, `usb`, `removable`, `stormbootx` (the partition holding `stormboot/`, or `unknown: …`) and `wipe_all_skips` (why `POST /disks/wipe` would leave it alone; empty: it would be wiped). While a disk operation runs, the stormbootx check cannot run, so `wipe_all_skips` says its result is unknown (#47, #50) |
| GET | `/disks/detail/{dev}` | Detailed info for a specific disk (e.g., `/disks/detail/sda`) |
| POST | `/disks/partition/{dev}` | Create partition table. Parameters: `label=gpt\|msdos` (default: gpt) |
| POST | `/disks/format/{dev}` | Format a partition. Parameters: `fstype=ext4\|xfs\|vfat` (default: ext4) |
| POST | `/disks/wipe` | Wipe and verify all **data** disks. Never the boot device, USB or removable media, or a disk with a stormbootx ESP (`stormboot/`); those are listed under `skipped` with the reason. Name one with `/disks/wipe/{dev}` to wipe it (#47, see below) |
| POST | `/disks/wipe/{dev}` | Wipe and verify one whole disk, whatever it is: the boot stick too (see below) |
| POST | `/disks/image/{dev}` | Write a raw boot image to a whole disk (a boot stick) and verify it (see below) |
| POST | `/disks/secure-erase/{dev}` | Erase one whole disk. Rejects partitions, in-use disks and unsafe NVMe controller scope before an erase command. ATA security erase, NVMe format and zero-write fallback are detailed in [Secure erase](docs/secure-erase.md). |

`{dev}` on the disk routes must be a plain kernel name (`sda`, `sda1`, `nvme0n1p2`: letters, digits, `_ . : -`, starting with a letter or digit) or the call is 400; a name not under `/sys/class/block` is 404. No request value is ever run through a shell: every command takes its values as separate arguments (#38).

Form parameters on firmware update, BIOS update, disk partition, disk format
and image requests accept URL query parameters, URL-encoded bodies and
multipart bodies. `POST /disks/image/{dev}` requires `url` and `sha256`;
`keep_local_conf` defaults to false. With no firmware update `url`, the
handler selects a bundled Mellanox firmware file and verifies it against
the device before burning it.

### Firmware & BIOS

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/firmware` | List bundled Mellanox firmware files (`/usr/share/firmware/mellanox/*.bin`) |
| POST | `/firmware/update` | Update Mellanox NIC firmware. Parameters: `device=<pci_addr>` (`05:00.0` or `0000:05:00.0`, anything else is 400), optional `url=<firmware_url>` (http(s) only, else 400) |
| GET | `/bios` | BIOS version and update availability (known boards: X9SRD-F → 3.2b, file in `/usr/share/firmware/bios/`) |
| POST | `/bios/update` | Check board/version, firmware file and flashrom probe; only flash when `force=true` (default: false). Goldens carry no BIOS file today (#28), so there is nothing to apply |
| POST | `/bios/configure` | JSON `{"quick_boot", "quiet_boot", "disable_pxe_nics"}`: quick/quiet boot through `sum`, PXE removed from the EFI boot entries of the named NICs through `efibootmgr`. A filter names NIC drivers or vendors (`mellanox`, `mlx4`, `intel`), never boot-entry text; an entry is removed only when it carries the MAC of a matching NIC, and nothing is removed if no network entry of another NIC would remain (#39) |
| GET | `/bios/config` | The whole BIOS configuration file (`sum -c GetCurrentBiosCfg`), returned as-is (text, or XML on newer boards) |
| POST | `/bios/config` | Apply a file from `GET /bios/config` as the request body (`sum -c ChangeBiosCfg`); takes effect on the next reboot |

### Boot Order (UEFI)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/boot/order` | EFI boot entries (`num`, `name`, `active`, `path`), `order`, `boot_current`, `boot_next`, `timeout` (`efibootmgr -v`) |
| POST | `/boot/order` | JSON `{"order": ["0003","0001"], "next": "0003"}` — either or both; every number must be an existing `BootXXXX` entry |

Both need the agent to have been booted in UEFI mode (efivarfs); in legacy BIOS mode they answer 503.

### API Examples

```bash
# System info
curl http://server1:8080/system

# List all disks with firmware and SMART data
curl http://server1:8080/disks

# Detailed info for a single disk
curl http://server1:8080/disks/detail/sda

# Create GPT partition table
curl -X POST http://server1:8080/disks/partition/sda

# Format as ext4
curl -X POST http://server1:8080/disks/format/sda1?fstype=ext4

# Secure erase a disk
curl -X POST http://server1:8080/disks/secure-erase/sda

# Wipe a specific disk
curl -X POST http://server1:8080/disks/wipe/sda

# Reset IPMI credentials
curl -X POST http://server1:8080/ipmi/reset

# Update Mellanox NIC firmware
curl -X POST http://server1:8080/firmware/update -d "device=05:00.0"

# Copy one blade's BIOS setup to another (reboot the target to apply).
# In-band sum is unproven on X9 (#45): it needs the BIOS's "virtual driver"
# or sum_bios.ko, which the image lacks. Out-of-band sum against the BMC
# (from stormcentral's VM) is what has been used on the X9 blades.
curl -s http://server1:8080/bios/config -o bios.cfg
curl -X POST --data-binary @bios.cfg http://server2:8080/bios/config

# Boot order: show it, then put Boot0003 first and boot Boot0001 once
curl http://server1:8080/boot/order
curl -X POST http://server1:8080/boot/order \
  -H 'Content-Type: application/json' -d '{"order": ["0003","0001","0000"], "next": "0001"}'

# Configure BIOS — disable PXE on Mellanox NICs, enable quick boot
curl -X POST http://server1:8080/bios/configure \
  -H 'Content-Type: application/json' \
  -d '{"quick_boot": true, "quiet_boot": true, "disable_pxe_nics": ["mellanox"]}'
```

**What the all-disks wipe skips (#47).** `POST /disks/wipe` with no device
once took the stormbootx boot sticks of C2NR0Q2 and server8 along with their
data drives. It now leaves a disk alone, and lists it under `skipped` (and in
`verdicts` as `skipped: <why>`), when it is:

- the **boot device**: the disk that the firmware's `BootCurrent` entry points
  at. It is found by the entry's `HD()` partition GUID or MBR signature, else
  by its PCI path narrowed by `Sata()` port or `NVMe()` namespace. If the path
  is ambiguous, every disk under it is skipped. On a legacy BIOS boot there is
  no `BootCurrent`, so only the other rules apply. Under UEFI, if the boot
  entries can't be read, the all-disks wipe wipes nothing (HTTP 500, step
  `boot device`);
- a **USB** device (its sysfs path runs through a USB bus), or **removable**
  (`/sys/block/<disk>/removable` = 1): sticks, card readers, BMC virtual media;
- a **stormbootx disk**: a FAT/ESP partition holding `stormboot/`, on any bus.
  A FAT/ESP partition that cannot be mounted and read also counts, since the
  wipe can't tell it is not a stick.

If every disk is skipped, the answer is 404 with nothing wiped. To wipe a
skipped disk, name it: `POST /disks/wipe/{dev}` wipes any whole disk that is
not in use. `GET /disks` shows the same facts per disk.

A wipe (`POST /disks/wipe[/{dev}]`) refuses a disk that is mounted, used as
swap or held by device-mapper/md. Otherwise, for each disk:

1. `wipefs -a` on every partition, then on the disk
2. `sgdisk --zap-all` (GPT, its backup, the protective MBR)
3. `blkdiscard`, only on a non-rotational disk (`queue/rotational` = 0); on a
   spinning disk it does nothing. "Not supported" is noted, not a failure
4. zero the first and last 64 MiB of the disk and the first 1 GiB of every old
   partition
5. re-read the partition table, then verify: no partitions left, `wipefs`
   finds no signature, and the first and last MiB read back zero

What `ok` means: every disk is free of partition tables, filesystem/RAID/LVM
signatures, and reads zero in its first and last 64 MiB and the first 1 GiB of
each old partition — the same on a rotational disk as on an SSD (an SSD also
gets `blkdiscard`). It is **not** a full overwrite: most of the old data is
still on the platters (use `/disks/secure-erase/{dev}` for that). On a 2 TB
HDD a wipe writes 1-5 GiB, so it takes seconds to a couple of minutes; an
answer within a minute is normal for an `ok` as well as for an `error`.

`status` is `ok` only when every disk verified; otherwise HTTP 500 with
`status: error`. The answer leads with what failed (#46), before the long
per-step data:

```json
{
  "status": "error",
  "error": {"device": "/dev/sdb", "step": "zero", "message": "64 MiB in 2 region(s): write at 0: ... no medium found"},
  "message": "Wipe failed on 1 of 2 disk(s): /dev/sdb failed at zero: write at 0: no medium found",
  "verdicts": {"/dev/sda": "wiped and verified", "/dev/sdb": "failed at zero: write at 0: no medium found"},
  "failures": [{"device": "/dev/sdb", "step": "zero", "message": "64 MiB in 2 region(s): write at 0: ... no medium found"}],
  "data": {"/dev/sda": {"device": "/dev/sda", "verdict": "...", "verified": true, "seconds": 41.2, "steps": [...]}, ...}
}
```

- `error`: the first failed disk (in wipe order), its failed step and message.
  A request refused before any disk is touched has one too (`step`
  `request`, `lock` (409), `check disk` (404), `list disks`).
- `verdicts`: one line per disk, `wiped and verified` or `failed at <step>: <message>`.
- `failures`: every failed disk, same shape as `error`.
- `data`: per device `verdict`, `verified`, `failed_step`, `error`,
  `seconds`, `rotational`, `partitions_before` and `steps` (`step`, `ok`,
  `output`). The checks before the first command are steps as well:
  `check disk` (a whole disk, size not 0), `read partitions`, `in-use check`.

Unlike the other endpoints, the wipe's `error` is an object, not a string.
The all-disks form checks the boot and removable-media protections above
before acting on each disk. A named disk with no medium fails at `check disk`.

Verified on a real blade (#24, 2026-10-10): server1's Seagate ST2000DM008
HDD (4 partitions) wiped in the -maint image to `ok`, `verified: true`, no
`blkdiscard` step, no partitions left. The SSD path (blkdiscard) is checked
under QEMU only.

An image write (`POST /disks/image/{dev}`, #36) puts a raw disk image onto a
whole disk. The original boot-stick upgrade use was withdrawn by the owner;
whether to retain this endpoint is tracked in #37. It has run under QEMU,
not on a real node. Parameters (form or query): `url=` (http/https, required),
`sha256=` (64 hex digits, required), `keep_local_conf=true` (optional).
One disk operation runs at a time: an image write, a wipe, a partition, a
format or a secure erase holds one lock from its device checks to its
answer, and any of them asked for meanwhile gets HTTP 409 (#40). The steps:

1. refuse a disk that is mounted, used as swap, held by device-mapper/md, or
   carries a stormblock slab (`STRMSLAB` at its start or at a partition's
   start) — the refusals `stormbootx-stick` makes (HTTP 409)
2. `keep_local_conf`: read `stormboot/local.conf` and `stormboot.conf` off
   the old stick's ESP (mounted read-only). Every FAT-signed or GPT
   EFI System partition is inspected; one that cannot be mounted or read
   fails the request before anything is downloaded or written (HTTP 500).
   Only an ESP without `stormboot/` (or without the file) is "nothing to
   carry" (#40)
3. download the image into RAM; refuse it unless its sha256 is the given one
   and it fits the disk (HTTP 422; a failed download is 502). It must also
   fit in MemAvailable less a 256 MiB reserve: no memory above the reserve
   is a refusal before the download, and MemAvailable falling under the
   reserve while it streams stops it (HTTP 507, #40)
4. a GPT image must have its GPT at the disk's logical block size (HTTP 422)
5. refuse again, zero the old disk's last MiB, write the image, fsync
6. read the written range back past the page cache and compare its sha256
7. GPT: `sgdisk -e` (backup GPT to the end of the disk) and `sgdisk -v` must
   find no problems; re-read the partition table
8. `keep_local_conf`: write the old `local.conf` onto the new ESP, plus a
   `name =`/`tag =` the old `stormboot.conf` had and the new one drops

Any failed step fails the request (HTTP 500 unless said above) with
`status: error`; `data` has the steps so far (`step`, `ok`, `output`),
`written`, `sha256`, `verified`, `gpt` and `local_conf_kept`. The image
loads USB host controllers and `usb-storage`/`uas` at boot so a stick shows
up. Checked under QEMU (a stick on xhci); not yet on a real node.


## Web UI

The web dashboard on port 80 provides:

- **System info** - hostname, kernel, CPU, cores
- **Memory** - total, used, free
- **Asset info** - manufacturer, product, serial, BIOS version, board
- **Network interfaces** - MAC, IP, state, speed, driver, firmware, model
- **Disks** - device, size, type (SSD/HDD/NVMe badges), model, serial, firmware, SMART health, temperature, power-on hours, with wipe and secure erase action buttons
- **lspci** - raw PCI device listing
- **lsblk** - raw block device listing

Auto-refreshes every 30 seconds.

The Wipe and Secure Erase buttons post to `/api/disks/...` on the UI's own
port and show the answer with its HTTP status (OK/FAILED and the JSON). Only
when no answer arrives at all (connection lost, agent gone) does the UI say
the outcome is unknown; check `/disks` before retrying. The API sends no CORS
headers; the UI never calls :8080 from the browser (#41).

## CLI Tools Available

When SSH'd into a booted server (`ssh root@<ip>`), the following tools are available:

| Tool | Purpose |
|------|---------|
| `lsblk` | List block devices |
| `lspci` | List PCI devices |
| `smartctl` | SMART disk diagnostics |
| `hdparm` | ATA drive parameters and secure erase |
| `parted` | Disk partitioning |
| `mkfs.ext4` | Format ext4 filesystem |
| `mkfs.xfs` | Format XFS filesystem |
| `mkfs.vfat` | Format FAT32 filesystem |
| `nvme` | NVMe drive management, `nvme connect` for NVMe/TCP |
| `fio` | Storage benchmarking |
| `iscsiadm` | iSCSI initiator (open-iscsi) |
| `sum` | Supermicro Update Manager (BIOS settings) |
| `mlxup` | Mellanox firmware update |
| `ipmitool` | IPMI/BMC management |
| `ethtool` | Network interface configuration |
| `dmidecode` | DMI/SMBIOS hardware info |
| `mstflint` | Mellanox NIC firmware tools (best effort: from Alpine edge/testing, not required by the build) |
| `flashrom` | BIOS flash programming (best effort: not required by the build) |
| `efibootmgr` | EFI boot entry management |

## Boot Image

The image includes:

- Alpine Linux minimal rootfs
- Custom init script with automatic hardware detection
- Alpine `linux-lts` kernel with all of its modules; `init` loads (explicit
  `modprobe`, there is no hotplug): AHCI/SATA/SCSI, SAS (mpt3sas, mpt2sas,
  megaraid_sas, hpsa), NVMe plus `nvme_fabrics`/`nvme_tcp` (stormblock volumes and any
  NVMe-oF target), iSCSI (`iscsi_tcp`), IPMI, and the network drivers below.
  Then it coldplugs: every PCI mass-storage and network device gets the driver
  its modalias matches (blacklists in `/etc/modprobe.d` honoured), so a
  controller or NIC missing from those lists still comes up (#12)
- Dropbear SSH on port 22: root with an empty password (`-B`). Goldens carry no
  authorized keys, by design (#23)
- DHCP on eth0 first (it keeps the address if it already has one), then every
  other interface in the background, retried until the gateway answers.
  mlx4/ixgbe ports are forced to 10G with autoneg off (see `NETWORK.md`)
- Hostname from reverse DNS of eth0's address, about 10 s after boot
- NTP from `pool.ntp.org`: a boot sync bounded to 20 s (the API starts without it), then `ntpd` in the background
- No ACPI power-button handling: the ACPI power button is ignored, so leaving maintenance ends in a hard power cut (#31, open)
- Getty on ttyS0, ttyS1 and the console at 115200, with a banner giving the API URL
- Supermicro Update Manager (`sum`, in `/opt/sum` with its `ExternalData`;
  `/usr/bin/sum` links to it) and `mlxup`, from `pxeimage/tools/`. Both are
  glibc programs; the image is musl, so it carries a real glibc runtime for
  them: Debian trixie's `libc6`, `libgcc-s1`, `zlib1g` and `libstdc++6` in
  `/usr/lib/x86_64-linux-gnu`, with `/lib64/ld-linux-x86-64.so.2` pointing at
  Debian's loader (Alpine's `gcompat` shim lacks symbols `sum` needs, #14).
  The build fails if `sum` does not run, or `mlxup` does not link, against it
- The build fails if any program or library in the image is missing a shared
  library it needs (`readelf` over every ELF; needs binutils on the builder)
- Mellanox ConnectX-3 firmware 2.42.5000 (MCX311A-XCAT) in `/usr/share/firmware/mellanox/`,
  from a pinned content.mellanox.com URL checked against its sha256: the build
  fails if it is missing or changed (#13)
- No BIOS file: `/usr/share/firmware/bios/` is empty in goldens. supermicro.com
  refuses scripted downloads, so where the X9SRD-F 3.2b file comes from is open (#28)

### Network Drivers Loaded at Boot

Named, in this order (it decides which NIC is `eth0`), then any other NIC by
PCI coldplug:

- Intel: e1000, e1000e, igb, ixgbe, i40e (40G), ice (100G; its DDP package
  `intel/ice/ddp/ice.pkg` is in the base rootfs's `/lib/firmware`)
- Mellanox: mlx4_core, mlx4_en, mlx5_core
- Realtek: r8169
- Virtual: virtio_net

### Build

`deploy/build-golden.sh <golden> OUT` is the recipe stormcentral runs. It is
unprivileged and keeps everything under `$TMPDIR` and `OUT`:

1. Require Go 1.26.12 or 1.27.5 or newer, then `go build` the agent
   (static, linux/amd64). The build checks the version embedded in the
   binary before packaging it; the `BUILD` manifest records the Go version.
   Build entry points set `GOTOOLCHAIN=auto` so a host with an older Go can
   fetch the version required by `go.mod`. This floor covers
   [GO-2026-7037](https://pkg.go.dev/vuln/GO-2026-7037).
2. `pxeimage/build.sh`: Alpine 3.20 rootfs (end of life since 2026-04-01, so no security fixes; move to 3.22/3.23 is #33) + `linux-lts` kernel and all its
   modules + tools, every package found by name in the Alpine index (a missing
   required package fails the build), packed as a root-owned gzip cpio.
3. `baremetalservices`: `pxeimage/build-iso.sh` → `OUT/boot/baremetalservices.iso`.
   `baremetalservices-maint`: `pxeimage/build-disk.sh` → `OUT/boot/baremetalservices-maint.iso`
   (stormcentral's file name for every media golden; the bytes are a GPT disk image).

OUT also holds `vmlinuz`, `initramfs`, `BUILD` and `SHA256SUMS`. The recipe
refuses a checkout with uncommitted changes and a non-empty OUT.

Both images boot the kernel with `console=tty0 console=ttyS0,115200n8
console=ttyS1,115200n8 iomem=relaxed` (the ISO adds `ip=dhcp`; `build-disk.sh`
takes `CMDLINE` to override it for -maint).

`make build`, `make run` and `make test` are for local development. `make
pxeimage` and `make iso` still run `build.sh` and `build-iso.sh` with their
defaults (output in `pxeimage/boot/` and `./baremetalservices.iso`), but goldens
come only from `deploy/build-golden.sh`. `pxeimage/boot/pxelinux.*` are left over
from the retired TFTP deploy.

Build script overrides are `BUILD_DIR` (temporary rootfs), `OUTPUT_DIR`
(`pxeimage/boot`), `BOOT_DIR` (`pxeimage/boot`), `ISO_OUTPUT`
(`./baremetalservices.iso`), `SYSLINUX_CACHE` (`pxeimage/.syslinux-cache`),
`UKI_STUB` (`/usr/lib/systemd/boot/efi/linuxx64.efi.stub`) and `CMDLINE`
(the -maint kernel command line shown above). The golden recipe supplies
its own scratch and output paths. Its Go entry points set `GOTOOLCHAIN=auto`
and check both the selected toolchain and packaged binary.

Build host needs: Go 1.26.12+ on the 1.26 branch, 1.27.5+ on 1.27, or 1.28+;
curl, cpio, gzip, unzip, depmod, xorriso,
grub(2)-mkstandalone with x86_64-efi modules, mtools, dosfstools, objcopy and
the systemd-boot EFI stub (`/usr/lib/systemd/boot/efi/linuxx64.efi.stub`),
python3. The build VM (Fedora 43 template) has them all.

### Test

`test/run.sh` (run it with `sc-build test/run.sh`) runs `go vet`/`go test`,
checks the Go toolchain floor, builds both goldens, and boots each under QEMU
the way it is used. Go tests include normal multipart form requests to the
firmware, partition, format and image handlers:

| Mode | Boots | Firmware |
|------|-------|----------|
| `disk` | the -maint image as a virtio disk with 4096-byte logical blocks | OVMF (UEFI) |
| `iso` | the ISO as a CD-ROM | OVMF (UEFI) |
| `bios` | the ISO as a CD-ROM | SeaBIOS (legacy) |

Each passes when the getty banner is on the serial console and the agent
answers `/health`, `/system` and (UEFI) `/boot/order` over the guest's DHCP'd
network. Two scratch AHCI disks (an HDD and an SSD with discard) are
partitioned, formatted and wiped through the API, and the wipe is checked
from inside and from the host (#15). The guest has an emulated BMC (`ipmi-bmc-sim` on KCS), and
`/bios/config` must show `sum` ran (it then refuses QEMU's non-Supermicro
board, but never with a loader error, #14). `test/boot-ovmf.sh <mode> <image>` runs one.

## Network Boot (stormbootx)

Booting the ISO from an X9 BMC's virtual CD is very slow (the BMC reads it over
SMB1 in small reads; ISOLINUX sits at `Loading /initramfs...` for minutes).
Instead the blade boots **stormbootx** (small, quick from virtual CD or the
NIC), and stormbootx claims `boothost/<host>` from the storage engine: when that
points at the `baremetalservices-maint` golden, stormbootx attaches a
copy-on-write clone over NVMe/TCP, reads `\EFI\BOOT\BOOTX64.EFI` off the ESP
itself (its `esp.rs`: GPT at the disk's block size, FAT at 4096-byte sectors)
and starts it — the same path a release boots by.

The `-maint` image is built for that path:

- **4096-byte blocks**, like every stormblock volume: GPT header at byte 4096,
  the ESP at 1 MiB, FAT16 (FAT32 past ~240 MiB) at 4096-byte sectors.
- **A unified kernel image** (systemd-stub + kernel + initramfs + command line
  `console=tty0 console=ttyS0,115200n8 console=ttyS1,115200n8 iomem=relaxed`).
  Once loaded nothing else is read from the volume, so the kernel taking the
  NIC over (and the NVMe/TCP session with it) costs nothing.

Pointing a machine's boothost at the -maint golden (and back to its release)
is stormcentral's: see the work plan in `CLAUDE.md`.

## Hardware Support

Tested on Supermicro MicroCloud SYS-5037MR-H8TRF (8-node, X9SRD-F motherboards).
