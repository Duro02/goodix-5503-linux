#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 ]]; then
  printf 'usage: %s PACKAGE SOURCE_DATE_EPOCH\n' "$0" >&2
  exit 2
fi
package=$1
epoch=$2
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT

python - "$package" <<'PY'
from pathlib import PurePosixPath
import stat
import sys
import tarfile

package = sys.argv[1]
expected_links = {
    "usr/lib/libfprint-2.so": "libfprint-2.so.2",
    "usr/lib/libfprint-2.so.2": "libfprint-2.so.2.0.0",
}
seen = set()
links = {}
with tarfile.open(package, "r:*") as archive:
    for member in archive:
        name = member.name
        path = PurePosixPath(name)
        canonical = path.as_posix()
        if name != canonical:
            raise SystemExit(f"noncanonical archive path: {name}")
        if canonical in seen:
            raise SystemExit(f"duplicate archive path: {name}")
        seen.add(canonical)
        if (path.is_absolute() or ".." in path.parts or
            not (name in {".BUILDINFO", ".MTREE", ".PKGINFO", "usr", "usr/"}
                 or name.startswith("usr/"))):
            raise SystemExit(f"unsafe or unexpected package path: {name}")
        if member.uid != 0 or member.gid != 0:
            raise SystemExit(f"non-root archive owner: {name}")
        mode = stat.S_IMODE(member.mode)
        if member.isdir():
            if mode != 0o755:
                raise SystemExit(f"bad directory mode: {name}")
        elif member.issym():
            if mode != 0o777:
                raise SystemExit(f"bad symlink mode: {name}")
            if expected_links.get(name) != member.linkname:
                raise SystemExit(f"unsafe or unexpected symlink: {name}")
            links[name] = member.linkname
        elif member.isreg():
            if mode not in {0o644, 0o755}:
                raise SystemExit(f"bad file mode: {name}")
        else:
            raise SystemExit(f"unsafe archive entry type: {name}")
        if member.pax_headers:
            raise SystemExit(f"unexpected extended archive metadata: {name}")
if links != expected_links:
    raise SystemExit("required library symlinks are missing or duplicated")
PY

bsdtar -xOf "$package" .MTREE | gzip -dc > "$tmp/mtree"
if grep -Eiq '(^|[[:space:]])(capability|capabilities|xattr|flags)=' "$tmp/mtree"; then
  printf 'package mtree contains capabilities, xattrs, or file flags\n' >&2
  exit 1
fi

bsdtar -xf "$package" -C "$tmp"
if command -v getcap >/dev/null && [[ -n $(getcap -r "$tmp/usr" 2>/dev/null) ]]; then
  printf 'package payload contains file capabilities\n' >&2
  exit 1
fi

pkginfo=$tmp/.PKGINFO
buildinfo=$tmp/.BUILDINFO
hwdb=$tmp/usr/lib/udev/hwdb.d/60-autosuspend-libfprint-2.hwdb
library=$tmp/usr/lib/libfprint-2.so.2.0.0
keep_running=$tmp/usr/lib/systemd/system/fprintd.service.d/20-goodix5503-keep-running.conf
no_core=$tmp/usr/lib/systemd/system/fprintd.service.d/10-goodix5503-no-core.conf
resume_hook=$tmp/usr/lib/systemd/system-sleep/goodix5503-fprintd-restart
warmup=$tmp/usr/lib/systemd/user/goodix-warmup.service
grep -qx 'pkgname = libfprint-goodix5503' "$pkginfo"
grep -qx 'pkgver = 1.94.100-45' "$pkginfo"
grep -qx 'provides = libfprint=1.94.100' "$pkginfo"
grep -qx 'provides = libfprint-2.so=2-64' "$pkginfo"
grep -qx "builddate = $epoch" "$pkginfo"
grep -qx "builddate = $epoch" "$buildinfo"
grep -qx 'packager = goodix-5503-linux release builder' "$buildinfo"
grep -qx 'builddir = /tmp/goodix5503-arch-package-build/build' "$buildinfo"
grep -qx 'startdir = /tmp/goodix5503-arch-package-build/run' "$buildinfo"
if grep -Eq '/home/|/Users/' "$buildinfo"; then
  printf 'package build metadata contains a personal checkout path\n' >&2
  exit 1
fi

grep -qx 'ExecStart=/usr/lib/fprintd --no-timeout' "$keep_running"
grep -qx 'LimitCORE=0' "$no_core"
grep -qx '\[ "$1" = post \] && systemctl restart fprintd.service' "$resume_hook"
grep -qx 'ExecStart=/usr/bin/timeout 10 /usr/bin/fprintd-verify %u' "$warmup"
[[ $(stat -c %a "$keep_running") == 644 ]]
[[ $(stat -c %a "$no_core") == 644 ]]
[[ $(stat -c %a "$resume_hook") == 755 ]]
[[ $(stat -c %a "$warmup") == 644 ]]
[[ $(stat -c %a "$tmp/usr/bin/goodix5503-enroll") == 755 ]]
head -n 1 "$tmp/usr/bin/goodix5503-enroll" | grep -Fxq '#!/usr/bin/env python3'
grep -Fxq 'TRAINING = 40' "$tmp/usr/bin/goodix5503-enroll"
grep -Fxq 'CHECKS = 8' "$tmp/usr/bin/goodix5503-enroll"
[[ ! -e $tmp/usr/share/applications/goodix5503-enroll.desktop ]]
if find "$tmp/usr/lib/systemd" -type f \( -name 'debug.conf' -o -name 'dump.conf' -o -name 'quality.conf' \) | grep -q .; then
  printf 'package unexpectedly enables diagnostic/experimental drop-ins\n' >&2
  exit 1
fi

python - "$hwdb" <<'PY'
from pathlib import Path
import sys
text = Path(sys.argv[1]).read_text()
marker = '# Supported by libfprint driver goodix5503\n'
entry = marker + 'usb:v27C6p5503*\n ID_AUTOSUSPEND=1\n ID_PERSIST=0\n'
assert text.count(marker) == 1
assert text.count('usb:v27C6p5503*') == 1
assert entry in text
parts = text.split('# Known unsupported devices', 1)
assert len(parts) == 2 and 'usb:v27C6p5503*' not in parts[1]
PY

readelf -d "$library" > "$tmp/dynamic"
grep -q 'SONAME.*libfprint-2.so.2' "$tmp/dynamic"
if grep -Eq 'RPATH|RUNPATH' "$tmp/dynamic"; then
  printf 'installed library contains RPATH/RUNPATH\n' >&2
  exit 1
fi
needed=$(sed -n 's/.*Shared library: \[\([^]]*\)\].*/\1/p' "$tmp/dynamic")
# GNU ld may elide the direct flann NEEDED entry with --as-needed because the
# features module owns that dependency; require the modules directly used here.
# The opencv soname suffix tracks the installed minor release (5.0 -> .500,
# 5.1 -> .501), so derive it from the linked library instead of pinning it.
opencv_suffixes=$(sed -n 's/^libopencv_core\.so\.\([0-9][0-9]*\)$/\1/p' <<< "$needed" | sort -u)
if [[ -z $opencv_suffixes || $(wc -l <<< "$opencv_suffixes") -ne 1 ]]; then
  printf 'expected exactly one libopencv_core soname, found: %s\n' "${opencv_suffixes:-none}" >&2
  exit 1
fi
for module in core features imgproc; do
  if ! grep -qx "libopencv_${module}.so.${opencv_suffixes}" <<< "$needed"; then
    printf 'missing libopencv_%s.so.%s dependency\n' "$module" "$opencv_suffixes" >&2
    exit 1
  fi
done
if grep -Eq 'opencv_(world|dnn|highgui|video|videoio|calib3d|objdetect)|vtk|hdf' <<< "$needed"; then
  printf 'unexpected direct image/ML dependency\n' >&2
  exit 1
fi
if nm -D --defined-only "$library" | grep -Eiq 'sigfm|goodix5503'; then
  printf 'private Goodix/SIGFM symbol exported from public library\n' >&2
  exit 1
fi
ldd -r "$library" > "$tmp/ldd"
if grep -q 'not found' "$tmp/ldd"; then
  cat "$tmp/ldd" >&2
  exit 1
fi

printf 'ARCHIVE AUDIT PASSED\n'
printf 'Direct dependencies:\n%s\n' "$needed"
