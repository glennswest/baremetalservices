# Secure erase API

`POST /disks/secure-erase/{dev}` runs on the JSON API port (`PORT`, default
8080), or at `/api/disks/secure-erase/{dev}` on the port 80 web server. There
is no authentication. It is destructive and shares a lock with image writes,
wipes, partitioning and formatting; a concurrent disk operation returns 409.

`{dev}` is a kernel block-device name, such as `sda` or `nvme0n1`. A malformed
name returns 400, a name missing from `/sys/class/block` returns 404, and a
partition returns 400. The handler checks the whole disk and its partitions
for mounts, swap and device holders; an in-use disk returns 409 before an
erase command. If it cannot list partitions, it returns 500.

## NVMe

The handler reads `nvme id-ctrl /dev/nvmeX -o json` before formatting a
namespace. If Format NVM attributes say format or secure erase applies to all
namespaces, it lists that controller's namespaces; any sibling causes 409.
An unreadable attribute, or an unreadable namespace list when a list is
needed, causes 500. No format runs in either case.

Otherwise it runs `nvme format /dev/{dev} --ses=1`. A successful format must
read back as zero at the head, tail and sample points across the namespace.
If that read-back is nonzero, the handler writes zeros over the entire
namespace and verifies those points again; success reports
`data.method = "nvme-format+zero"`. A failed format tries `blkdiscard`, then
the full zero write and verification. Discard is best effort. A failed size
lookup, zero write or verification returns 500. The response's `data` is a
map of strings: it includes `method`, decimal `size_bytes`, `verified`
(a description of the zero sample points) and, where applicable,
`format_readback`, `blkdiscard` and `zero`.

## ATA and other non-NVMe disks

The handler reads the `Security:` section of `hdparm -I`. It uses ATA security
erase only when that section has its own `supported` line. Enhanced erase is
selected when the section also says `supported: enhanced erase`; if enhanced
erase fails, standard erase is attempted. A frozen drive returns 409. After
setting the temporary password, a failed erase attempts to disable security;
if that fails too, the error names the password needed for recovery. An ATA
erase command's success is reported as such; this path does not perform a
zero read-back.

When ATA security is absent or the identify output cannot establish support,
the handler tries `blkdiscard`, writes zeros over the whole disk and verifies
the head, tail and sample points past the page cache. A failed write or
verification returns 500. This fallback reports
`data.method = "blkdiscard+zero (no ATA secure erase support)"`.

The pre-command refusals, NVMe nonzero-format fallback and ATA support parser
have handler tests. The three QEMU boot modes verify single-namespace NVMe
zero read-back; they do not exercise a real multi-namespace controller or a
physical ATA security erase.
