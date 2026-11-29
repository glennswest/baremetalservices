#!/bin/bash
# Boot a built baremetalservices image under QEMU and check the agent answers
# (#2). Needs qemu-system-x86_64 and OVMF (edk2-ovmf); KVM if /dev/kvm is
# writable, TCG otherwise.
#
#   test/boot-ovmf.sh disk IMAGE   # the -maint golden: 4096-byte virtio disk, UEFI
#   test/boot-ovmf.sh iso  IMAGE   # the ISO golden: CD-ROM, UEFI
#   test/boot-ovmf.sh bios IMAGE   # the ISO golden: CD-ROM, legacy BIOS (SeaBIOS)
#
# PASS means: the firmware started the image, the kernel ran our init, and
# the getty banner init writes is on a serial console, and the agent answered GET /health, /system and /boot/order (UEFI only) over the
# guest's DHCP'd network. The guest has an emulated BMC (ipmi-bmc-sim on a
# KCS interface), and GET /bios/config must show that sum ran on the image's
# glibc (#14): QEMU's board is not a Supermicro one, so sum itself refuses,
# but never with a loader error.
# Two scratch AHCI disks, an HDD (rotation_rate 7200) and an SSD (rotation_rate
# 1, discard on), are partitioned and formatted through the API and then
# wiped with POST /disks/wipe/{dev} (#15): the wipe must say it verified, the
# partitions must be gone, and on the host both images must read zero at the
# head and the tail.
# NIC drivers (#12): a second NIC, vmxnet3, is in no list init names, so only
# init's PCI modalias coldplug can bring it up: /network must show an
# interface driven by vmxnet3. i40e and ice (no QEMU model) must have loaded:
# their banners are in the kernel log on the serial console.
# Image write (#36): POST /disks/image/{dev} must refuse a disk with a
# stormblock slab and a wrong sha256 (leaving the stick as it was), then write
# a new stick image (made by test/mkstick.py, served from the host) onto an
# old stick on a USB disk (xhci + usb-storage, so init must load USB) with
# keep_local_conf=true. On the host the stick must hold the new ESP, the old
# local.conf plus the name/tag the new stormboot.conf drops, and a backup GPT
# at the end of the disk.
set -uo pipefail

MODE="${1:?usage: boot-ovmf.sh disk|iso|bios IMAGE}"
IMAGE="${2:?usage: boot-ovmf.sh disk|iso|bios IMAGE}"
OVMF_CODE="${OVMF_CODE:-/usr/share/edk2/ovmf/OVMF_CODE.fd}"
OVMF_VARS="${OVMF_VARS:-/usr/share/edk2/ovmf/OVMF_VARS.fd}"
BOOT_TIMEOUT="${BOOT_TIMEOUT:-300}"

say() { printf '[boot-%s] %s\n' "$MODE" "$*"; }
W="$(mktemp -d "${TMPDIR:-/tmp}/bms-boot.XXXXXX")"
QPID=""
HPID=""
cleanup() { [ -n "$QPID" ] && kill "$QPID" 2>/dev/null; [ -n "$HPID" ] && kill "$HPID" 2>/dev/null; wait 2>/dev/null; rm -rf "$W"; }
trap cleanup EXIT

ACCEL=tcg; [[ -w /dev/kvm ]] && ACCEL=kvm
PORT=$(( 20000 + RANDOM % 19999 ))
WPORT=$(( PORT + 1 ))   # the web UI (:80), which also serves the API under /api/ (#41)
cp "$IMAGE" "$W/image"     # the guest may write to its disk; never to the golden

for d in hdd ssd; do truncate -s 4G "$W/$d.img"; done
SCRATCH=(-drive if=none,id=hdd,format=raw,file="$W/hdd.img"
         -device ide-hd,bus=ide.4,drive=hdd,serial=WIPEHDD,rotation_rate=7200
         -drive if=none,id=ssd,format=raw,discard=unmap,file="$W/ssd.img"
         -device ide-hd,bus=ide.5,drive=ssd,serial=WIPESSD,rotation_rate=1)

# Image write (#36): an old boot stick (0.37.0-like: name/tag in
# stormboot.conf, a local.conf) at the start of a 1 GiB USB disk on xhci, a
# new image (0.39.0-like: no name/tag) served from the host, and a 64 MiB disk
# with a stormblock slab header that must be refused.
mkdir -p "$W/srv" "$W/old" "$W/new"
head -c 300000 /dev/urandom >"$W/old/BOOTX64.EFI"
head -c 400000 /dev/urandom >"$W/new/BOOTX64.EFI"
printf 'version = 0.37.0\nname = forge1\ntag = forge\n' >"$W/old/stormboot.conf"
printf 'portal = 10.0.0.1\n' >"$W/old/local.conf"
printf 'version = 0.39.0\n' >"$W/new/stormboot.conf"
printf '# defaults\n' >"$W/new/local.conf"
for v in old new; do
    python3 "$(dirname "$0")/mkstick.py" "$W/$v.img" 32 EFI/BOOT/BOOTX64.EFI="$W/$v/BOOTX64.EFI" \
        stormboot/stormboot.conf="$W/$v/stormboot.conf" stormboot/local.conf="$W/$v/local.conf" \
        || { say "FAIL: mkstick $v"; exit 1; }
done
mv "$W/new.img" "$W/srv/new.img"
truncate -s 1G "$W/stick.img"; dd if="$W/old.img" of="$W/stick.img" conv=notrunc status=none
truncate -s 64M "$W/slab.img"; printf STRMSLAB | dd of="$W/slab.img" conv=notrunc status=none
SCRATCH+=(-drive if=none,id=slab,format=raw,file="$W/slab.img"
          -device ide-hd,bus=ide.2,drive=slab,serial=SLABDISK
          -device qemu-xhci,id=xhci
          -drive if=none,id=stick,format=raw,file="$W/stick.img"
          -device usb-storage,bus=xhci.0,drive=stick,serial=IMGSTICK)
# Review findings (#39): an NVMe disk whose SMART critical_warning is raised
# over QMP mid-test; a 96 MiB virtio disk of random data for the secure-erase
# fallback (no ATA security), and an 80 MiB read-only one it must fail on.
truncate -s 48M "$W/nvme.img"
printf x | dd of="$W/nvme.img" bs=1 seek=$((48 * 1024 * 1024 - 1)) conv=notrunc status=none
head -c $((96 << 20)) /dev/urandom >"$W/erase.img"
head -c $((80 << 20)) /dev/urandom >"$W/erasero.img"
cp "$W/erasero.img" "$W/erasero.orig"
SCRATCH+=(-drive if=none,id=nvd,format=raw,file="$W/nvme.img"
          -device nvme,id=nv0,serial=NVMEWARN,drive=nvd
          -drive if=none,id=er,format=raw,file="$W/erase.img"
          -device virtio-blk-pci,drive=er,serial=ERASEVD
          -drive if=none,id=ero,format=raw,readonly=on,file="$W/erasero.img"
          -device virtio-blk-pci,drive=ero,serial=ERASERO
          -qmp unix:"$W/qmp.sock",server=on,wait=off)
SPORT=$(( 40000 + RANDOM % 20000 ))
python3 -m http.server -b 127.0.0.1 -d "$W/srv" "$SPORT" >"$W/http.log" 2>&1 &
HPID=$!

FW=()
case "$MODE" in
disk)
    cp "$OVMF_VARS" "$W/vars.fd"
    FW=(-drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE" -drive if=pflash,format=raw,file="$W/vars.fd")
    DISK=(-drive if=none,id=d4k,format=raw,file="$W/image"
          -device virtio-blk-pci,drive=d4k,logical_block_size=4096,physical_block_size=4096,bootindex=0) ;;
iso)
    cp "$OVMF_VARS" "$W/vars.fd"
    FW=(-drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE" -drive if=pflash,format=raw,file="$W/vars.fd")
    DISK=(-drive if=none,id=cd,format=raw,media=cdrom,readonly=on,file="$W/image"
          -device ide-cd,bus=ide.0,drive=cd,bootindex=0) ;;
bios)
    DISK=(-drive if=none,id=cd,format=raw,media=cdrom,readonly=on,file="$W/image"
          -device ide-cd,bus=ide.0,drive=cd,bootindex=0) ;;
*) say "unknown mode $MODE"; exit 2 ;;
esac

say "booting $(basename "$IMAGE") ($(du -h "$IMAGE" | cut -f1), $ACCEL), API on :$PORT"
qemu-system-x86_64 -machine q35,accel=$ACCEL -cpu max -smp 2 -m 4096 -display none -no-reboot \
    "${FW[@]}" "${DISK[@]}" "${SCRATCH[@]}" \
    -device ipmi-bmc-sim,id=bmc0 -device isa-ipmi-kcs,bmc=bmc0 \
    -netdev user,id=n0,hostfwd=tcp:127.0.0.1:$PORT-:8080,hostfwd=tcp:127.0.0.1:$WPORT-:80 -device e1000e,netdev=n0 \
    -netdev user,id=n1,net=10.0.3.0/24 -device vmxnet3,netdev=n1 \
    -serial file:"$W/serial.log" -serial file:"$W/console.log" &
QPID=$!

ok=no
for ((i = 0; i < BOOT_TIMEOUT; i += 5)); do
    sleep 5
    kill -0 "$QPID" 2>/dev/null || { say "qemu exited"; break; }
    if curl -sf --max-time 3 "http://127.0.0.1:$PORT/health" >"$W/health.json" 2>/dev/null; then
        ok=yes; say "agent answered /health after ~${i}s"; break
    fi
done

# ttyS0 has the firmware and the kernel; init writes to /dev/console, the
# last console= on the command line (ttyS1).
console() { sed -e 's/\x1b\[[0-9;?]*[A-Za-z]//g' -e 's/\r//g' "$W/serial.log" "$W/console.log" | grep -av '^\s*$'; }
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
fail() { say "FAIL: $*"; say "--- serial console (last 60 lines) ---"; console | tail -60; exit 1; }

[ "$ok" = yes ] || fail "the agent never answered /health within ${BOOT_TIMEOUT}s"
for ((i = 0; i < 30; i++)); do
    console | grep -aq '   Bare Metal Services$' && break
    sleep 1
done
console | grep -aq '   Bare Metal Services$' || { ls -l "$W"; fail "the getty banner (/etc/issue from init) is not on the serial console"; }
say "console: $(console | grep -ac .) lines; $(console | grep -am1 'Linux version' | cut -c1-80)"
curl -sf --max-time 30 "http://127.0.0.1:$PORT/system" | grep -q '"status":"ok"' || fail "/system"
say "/system ok: $(curl -sf --max-time 30 "http://127.0.0.1:$PORT/system" | grep -o '"kernel":"[^"]*"')"
if [ "$MODE" != bios ]; then
    bo=$(curl -s --max-time 30 "http://127.0.0.1:$PORT/boot/order")
    echo "$bo" | grep -q '"status":"ok"' && echo "$bo" | grep -q '"entries":\[{' || fail "/boot/order: $bo"
    say "/boot/order ok: $(echo "$bo" | grep -o '"boot_current":"[^"]*"')"
fi
bc=$(curl -s --max-time 180 "http://127.0.0.1:$PORT/bios/config")
if grep -Eq 'Error relocating|symbol not found|error while loading shared libraries|not available' <<<"$bc" \
    || ! grep -q 'Supermicro Update Manager' <<<"$bc"; then
    fail "/bios/config: sum did not run: $bc"
fi
say "/bios/config: sum ran: $(grep -o 'Supermicro Update Manager[^\]*' <<<"$bc" | head -1); $(grep -o 'Error message:[^"]*' <<<"$bc" | sed 's/\\[nt]/ /g' | tr -s ' ' | cut -c1-120)"

# NIC drivers (#12).
for m in 'i40e: Intel(R) Ethernet Connection XL710' 'ice: Intel(R) Ethernet Connection E800'; do
    console | grep -aqF "$m" || fail "NIC drivers: ${m%%:*} not loaded (no '$m' in the kernel log)"
done
net=$(curl -s --max-time 30 "http://127.0.0.1:$PORT/network")
drv=$(json "' '.join(sorted(x['name']+'='+x['driver'] for x in d['data'] if x.get('driver')))" <<<"$net") || fail "/network: $net"
grep -q '=vmxnet3' <<<"$drv" || fail "NIC drivers: no vmxnet3 interface (coldplug): $drv"
grep -q 'eth0=e1000e' <<<"$drv" || fail "NIC drivers: eth0 is not the named-first e1000e: $drv"
say "NIC drivers ok: i40e and ice loaded; interfaces $drv"

fw=$(curl -s --max-time 30 "http://127.0.0.1:$PORT/firmware")
grep -q 'fw-ConnectX3-rel-2_42_5000-MCX311A-XCA_Ax-FlexBoot-3.4.752.bin' <<<"$fw" || fail "/firmware: no ConnectX-3 firmware (#13): $fw"
say "/firmware ok: ConnectX-3 2.42.5000 bundled"

# Disk wipe (#15).
api() { curl -s --max-time 600 "$@"; }
disks=$(api "http://127.0.0.1:$PORT/disks")
for kind in hdd ssd; do
    serial=WIPE${kind^^}
    name=$(json "next((x['name'] for x in d['data'] if x.get('serial')=='$serial'), '')" <<<"$disks")
    [ -n "$name" ] || fail "wipe: no disk with serial $serial in /disks: $disks"
    out=$(api -X POST "http://127.0.0.1:$PORT/disks/partition/$name")
    grep -q '"status":"ok"' <<<"$out" || fail "wipe: partition $name: $out"
    out=$(api -X POST -d fstype=ext4 "http://127.0.0.1:$PORT/disks/format/${name}1")
    grep -q '"status":"ok"' <<<"$out" || fail "wipe: format ${name}1: $out"
    out=$(curl -s --max-time 60 -w '\n%{http_code}' -X POST "http://127.0.0.1:$PORT/disks/secure-erase/${name}1")
    [ "${out##*$'\n'}" = 400 ] && grep -q 'whole disks only' <<<"$out" \
        || fail "secure erase: partition ${name}1 was not refused: $out"
    n=$(api "http://127.0.0.1:$PORT/disks/detail/$name" | json "len(d['data'].get('partitions') or [])")
    [ "$n" -ge 1 ] || fail "wipe: $name has no partition to wipe"
    out=$(api -X POST "http://127.0.0.1:$PORT/disks/wipe/$name")
    v=$(json "d['status']+' '+str(d['data']['/dev/$name']['verified'])+' '+str(d['data']['/dev/$name']['rotational'])+' '+','.join(s['step'].replace(' ','_') for s in d['data']['/dev/$name']['steps'])" <<<"$out") \
        || fail "wipe: $name: $out"
    case "$kind:$v" in
        hdd:"ok True True "*) grep -q blkdiscard <<<"$v" && fail "wipe: blkdiscard ran on the HDD: $v" ;;
        ssd:"ok True False "*) grep -q blkdiscard <<<"$v" || fail "wipe: no blkdiscard on the SSD: $v" ;;
        *) fail "wipe: $name ($kind): $v: $out" ;;
    esac
    n=$(api "http://127.0.0.1:$PORT/disks/detail/$name" | json "len(d['data'].get('partitions') or [])")
    [ "$n" -eq 0 ] || fail "wipe: $name still has $n partition(s)"
    python3 - "$W/$kind.img" <<'PY' || fail "wipe: $kind.img on the host is not zero at the head/tail"
import os, sys
f = open(sys.argv[1], 'rb'); size = os.path.getsize(sys.argv[1]); M = 64 << 20
for off in (0, size - M):
    f.seek(off)
    if f.read(M).count(0) != M: sys.exit(1)
PY
    vd=$(json "d['verdicts']['/dev/$name']+' '+str('error' in d)" <<<"$out")
    [ "$vd" = "wiped and verified False" ] || fail "wipe: $name: verdict/error '$vd': $out"
    say "wipe $kind ($name): verified; steps ${v##* }; host image zero at head and tail"
done
out=$(api -X POST "http://127.0.0.1:$PORT/disks/wipe/nosuchdisk")
grep -q '"status":"error"' <<<"$out" || fail "wipe: a missing disk did not fail: $out"

# Web UI (#41, cd8c1351e130): its disk buttons post to /api/ on its own
# origin (the API on :8080 is another origin and sends no CORS headers), and
# the web port answers them with the API's JSON and status.
page=$(curl -s --max-time 300 "http://127.0.0.1:$WPORT/") || fail "web UI: GET / on :80 did not answer"
grep -q "fetch('/api/disks/'" <<<"$page" || fail "web UI: no same-origin /api/disks/ fetch in the page"
grep -q ':8080/disks' <<<"$page" && fail "web UI: the page still posts to :8080"
out=$(curl -s --max-time 30 "http://127.0.0.1:$WPORT/api/health")
grep -q '"status":"ok"' <<<"$out" || fail "web UI: /api/health on :80: $out"
out=$(curl -s --max-time 60 -w '\n%{http_code}' -X POST "http://127.0.0.1:$WPORT/api/disks/wipe/nosuchdisk")
[ "${out##*$'\n'}" = 404 ] && grep -q '"status":"error"' <<<"$out" \
    || fail "web UI: POST /api/disks/wipe/nosuchdisk on :80 did not answer the JSON 404: $out"
say "web UI ok: page posts to /api/ on its own origin; :80/api/ answers (health ok, missing-disk wipe 404 JSON)"

# NVMe health (#39, be3bdc3dcdf0): PASSED with no warning, FAILED once
# critical_warning has the reliability bit (QEMU's smart_critical_warning).
disks=$(api "http://127.0.0.1:$PORT/disks")
nv=$(json "next((x['name'] for x in d['data'] if x['name'].startswith('nvme')), '')" <<<"$disks")
[ -n "$nv" ] || fail "nvme: no NVMe disk in /disks: $disks"
h=$(api "http://127.0.0.1:$PORT/disks/detail/$nv" | json "d['data'].get('smart_health','')")
[ "$h" = PASSED ] || fail "nvme: $nv with no critical warning: smart_health '$h'"
python3 - "$W/qmp.sock" <<'PY' || fail "nvme: qom-set smart_critical_warning over QMP"
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); f = s.makefile('rw')
f.readline()
for cmd in ({"execute": "qmp_capabilities"},
            {"execute": "qom-set", "arguments": {"path": "/machine/peripheral/nv0",
             "property": "smart_critical_warning", "value": 4}}):
    f.write(json.dumps(cmd) + "\n"); f.flush()
    while True:
        r = json.loads(f.readline())
        if 'error' in r: sys.exit(r['error'].get('desc'))
        if 'return' in r: break
PY
h=$(api "http://127.0.0.1:$PORT/disks/detail/$nv" | json "d['data'].get('smart_health','')")
[ "$h" = FAILED ] || fail "nvme: $nv with critical_warning 0x4: smart_health '$h'"
say "nvme ($nv): smart_health PASSED, then FAILED with critical_warning 0x4"
out=$(api -X POST "http://127.0.0.1:$PORT/disks/secure-erase/$nv")
v=$(json "d['status']+' '+d['data'].get('method','')+' '+d['data'].get('verified','')" <<<"$out") || fail "nvme secure erase: $out"
case "$v" in "ok nvme-format zero at "*|"ok blkdiscard+zero (nvme format failed) zero at "*) ;; *) fail "nvme secure erase: $v: $out" ;; esac
python3 -c "import sys; d=open(sys.argv[1],'rb').read(); sys.exit(d.count(0)!=len(d))" "$W/nvme.img" \
    || fail "nvme secure erase: host image still has data"
say "nvme secure erase: $v; host image all zero"

# Secure-erase fallback (#39, 516e4f885acb): no ATA security on virtio, so
# the disk is zeroed and read back; a read-only disk is a failure, not "wiped".
er=$(json "next((x['name'] for x in d['data'] if x.get('size')=='96M'), '')" <<<"$disks")
ero=$(json "next((x['name'] for x in d['data'] if x.get('size')=='80M'), '')" <<<"$disks")
[ -n "$er" ] && [ -n "$ero" ] || fail "erase: no 96M / 80M virtio disk in /disks: $disks"
out=$(api -X POST "http://127.0.0.1:$PORT/disks/secure-erase/$er")
v=$(json "d['status']+' '+d['data'].get('zero','')+' | '+d['data'].get('verified','')" <<<"$out") || fail "erase: $er: $out"
case "$v" in "ok success | zero at 16 points"*) ;; *) fail "erase: $er: $v: $out" ;; esac
python3 -c "import sys; d=open(sys.argv[1],'rb').read(); sys.exit(d.count(0)!=len(d))" "$W/erase.img" \
    || fail "erase: erase.img on the host is not all zero"
say "erase: $er zeroed and verified ($v); host image all zero"
out=$(api -X POST "http://127.0.0.1:$PORT/disks/secure-erase/$ero")
grep -q '"status":"error"' <<<"$out" || fail "erase: read-only $ero was reported erased: $out"
cmp -s "$W/erasero.img" "$W/erasero.orig" || fail "erase: the read-only disk changed"
say "erase: read-only $ero refused: $(json "d['error']" <<<"$out")"
# A failed wipe leads with what failed (#46): error {device, step, message}
# in the first 600 bytes, the step is the failed one in data, and the
# per-disk verdict says "failed at <step>".
out=$(api -X POST "http://127.0.0.1:$PORT/disks/wipe/$ero")
v=$(json "d['status']+'|'+d['error']['device']+'|'+d['error']['step']+'|'+str(d['error']['step'] in [s['step'] for s in d['data']['/dev/$ero']['steps'] if not s['ok']])+'|'+d['verdicts']['/dev/$ero']" <<<"$out") \
    || fail "wipe: read-only $ero: no error object: $out"
case "$v" in "error|/dev/$ero|"*"|True|failed at "*"not permitted"*) ;; *) fail "wipe: read-only $ero: $v: $out" ;; esac
head -c 600 <<<"$out" | grep -q "\"step\":\"$(cut -d'|' -f3 <<<"$v")\"" || fail "wipe: the failed step is not in the first 600 bytes: $out"
cmp -s "$W/erasero.img" "$W/erasero.orig" || fail "wipe: the read-only disk changed"
say "wipe: read-only $ero: $(cut -d'|' -f5 <<<"$v"); first 600 bytes: $(head -c 200 <<<"$out")"

# Image write (#36).
disks=$(api "http://127.0.0.1:$PORT/disks")
stick=$(json "next((x['name'] for x in d['data'] if x.get('serial')=='IMGSTICK' or x.get('size')=='1G'), '')" <<<"$disks")
slab=$(json "next((x['name'] for x in d['data'] if x.get('serial')=='SLABDISK' or x.get('size')=='64M'), '')" <<<"$disks")
[ -n "$stick" ] && [ -n "$slab" ] || fail "image: no USB stick (1G) or slab disk (64M) in /disks: $disks"
url="http://10.0.2.2:$SPORT/new.img"
sum=$(sha256sum "$W/srv/new.img" | cut -d' ' -f1)
out=$(api -X POST -d "url=$url" -d "sha256=$sum" "http://127.0.0.1:$PORT/disks/image/$slab")
grep -q '"status":"error"' <<<"$out" && grep -q STRMSLAB <<<"$out" || fail "image: the slab disk $slab was not refused: $out"
say "image: slab disk $slab refused: $(json "d['error']" <<<"$out")"
out=$(api -X POST -d "url=$url" -d "sha256=$(printf '0%.0s' {1..64})" "http://127.0.0.1:$PORT/disks/image/$stick")
grep -q '"status":"error"' <<<"$out" && grep -q 'sha256' <<<"$out" || fail "image: a wrong sha256 was not refused: $out"
cmp -s -n 1048576 "$W/old.img" "$W/stick.img" || fail "image: a refused image changed the stick"
say "image: wrong sha256 refused, stick untouched: $(json "d['error']" <<<"$out")"
out=$(api -X POST -d "url=$url" -d "sha256=$sum" -d keep_local_conf=true "http://127.0.0.1:$PORT/disks/image/$stick")
v=$(json "d['status']+' '+str(d['data']['verified'])+' '+d['data']['gpt']+' | '+', '.join(d['data'].get('local_conf_kept') or [])" <<<"$out") \
    || fail "image: $stick: $out"
case "$v" in
    "ok True 512-byte blocks | local.conf (18 bytes), name = forge1, tag = forge") ;;
    *) fail "image: $stick: $v: $out" ;;
esac
say "image: $stick written: $v; steps $(json "','.join(s['step'].replace(' ','_') for s in d['data']['steps'])" <<<"$out")"
# On the host: the new image's ESP, the old local.conf plus the identity the
# new stormboot.conf drops, the backup GPT at the end of the 1 GiB disk.
E="$W/stick.img@@1048576"
mtype -i "$E" ::/EFI/BOOT/BOOTX64.EFI | cmp -s - "$W/new/BOOTX64.EFI" || fail "image: BOOTX64.EFI on the stick is not the new one"
mtype -i "$E" ::/stormboot/stormboot.conf | cmp -s - "$W/new/stormboot.conf" || fail "image: stormboot.conf is not the new one"
lc=$(mtype -i "$E" ::/stormboot/local.conf)
[ "$lc" = "$(printf 'portal = 10.0.0.1\nname = forge1\ntag = forge')" ] || fail "image: local.conf on the stick: $lc"
[ "$(tail -c 512 "$W/stick.img" | head -c 8)" = "EFI PART" ] || fail "image: no backup GPT at the end of the stick"
say "image: on the host the stick has the new image, local.conf kept ($(tr '\n' ';' <<<"$lc")), backup GPT at its end"
# All-disks wipe (#47): it took the stormbootx sticks of C2NR0Q2 and server8.
# Put a stick image on the SATA HDD too (a stormbootx disk that is not USB),
# then POST /disks/wipe: the USB stick, that HDD and (disk mode) the boot disk
# are skipped and unchanged on the host; the SSD is wiped; the read-only
# virtio disk fails as before, so the answer is an error naming it.
disks=$(api "http://127.0.0.1:$PORT/disks")
hdd=$(json "next((x['name'] for x in d['data'] if x.get('serial')=='WIPEHDD'), '')" <<<"$disks")
ssd=$(json "next((x['name'] for x in d['data'] if x.get('serial')=='WIPESSD'), '')" <<<"$disks")
out=$(api -X POST -d "url=$url" -d "sha256=$sum" "http://127.0.0.1:$PORT/disks/image/$hdd")
grep -q '"status":"ok"' <<<"$out" || fail "wipe all: stick image onto $hdd: $out"
disks=$(api "http://127.0.0.1:$PORT/disks")
v=$(json "' '.join(x['name']+'='+('B' if x['boot_device'] else '')+('U' if x['usb'] else '')+('S' if x.get('stormbootx') else '') for x in d['data'])" <<<"$disks")
case " $v " in *" $stick=US "*) ;; *) fail "wipe all: /disks does not mark the stick $stick usb+stormbootx: $v" ;; esac
case " $v " in *" $hdd=S "*) ;; *) fail "wipe all: /disks does not mark $hdd stormbootx: $v" ;; esac
case " $v " in *" $ssd= "*) ;; *) fail "wipe all: /disks marks the SSD $ssd: $v" ;; esac
boot=$(json "' '.join(x['name'] for x in d['data'] if x['boot_device'])" <<<"$disks")
if [ "$MODE" = disk ]; then
    [ -n "$boot" ] && [ "${boot// /}" = "$boot" ] || fail "wipe all: disk mode wants one boot_device, got '$boot': $disks"
else
    [ -z "$boot" ] || fail "wipe all: $MODE mode (CD-ROM boot) marks a disk as boot_device: '$boot': $disks"
fi
say "wipe all: /disks marks $v (boot device: ${boot:-none, CD-ROM})"
before=$(sha256sum "$W/stick.img" "$W/hdd.img" "$W/image" | cut -d' ' -f1)
out=$(curl -s --max-time 600 -w '\n%{http_code}' -X POST "http://127.0.0.1:$PORT/disks/wipe")
code=${out##*$'\n'}; out=${out%$'\n'*}
want="$stick $hdd $boot"
v=$(json "d['status']+'|'+','.join(f['device'] for f in d.get('failures',[]))+'|'+' '.join(sorted(k[5:] for k in d.get('skipped',{})))+'|'+d['verdicts'].get('/dev/$ssd','')" <<<"$out") \
    || fail "wipe all: $code $out"
[ "$v" = "error|/dev/$ero|$(tr ' ' '\n' <<<"$want" | grep . | sort | tr '\n' ' ' | sed 's/ $//')|wiped and verified" ] && [ "$code" = 500 ] \
    || fail "wipe all: $code '$v': $out"
grep -q 'stormbootx' <<<"$(json "d['skipped']['/dev/$stick']+d['skipped']['/dev/$hdd']" <<<"$out")" || fail "wipe all: skip reasons: $out"
[ "$(sha256sum "$W/stick.img" "$W/hdd.img" "$W/image" | cut -d' ' -f1)" = "$before" ] || fail "wipe all: a skipped disk changed on the host"
say "wipe all: HTTP $code, skipped $(json "'; '.join(k+': '+v for k,v in sorted(d['skipped'].items()))" <<<"$out"); SSD wiped; stick, HDD and boot image unchanged on the host"
say "PASS"
