"""Verify only a freshly built arithmetic sample on a disposable, offline Tart clone."""
import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time
import uuid

from antirea.protectors import SHA, _hash, _json, _read
from samples.multilang.native.check_fixture import expected

# macOS route(8) may exit zero even when it reports 'not in table'.
ISOLATION = r"""
export LC_ALL=C
for family in inet inet6; do
    reply=$(/sbin/route -n get -"$family" default 2>&1) || exit 30
    test "$reply" = 'route: writing to routing socket: not in table' || exit 31
done
mounts=$(/sbin/mount)
case "$mounts" in *virtiofs*) exit 32;; esac
test ! -e '/Volumes/My Shared Files'
"""
CHECK = r"""
cd /private/tmp/antirea-check
case "$1" in
    ad_hoc) signer='^Signature=adhoc$' ;;
    developer_id) signer='^Authority=Developer ID Application:' ;;
    *) exit 40 ;;
esac
check_signer() {
    info=$(/usr/bin/codesign --display --verbose=4 "$1" 2>&1)
    printf '%s\n' "$info" | /usr/bin/grep -q "$signer"
}
/usr/bin/codesign --verify --strict Sample.dmg
check_signer Sample.dmg
/usr/bin/hdiutil verify -quiet Sample.dmg
mkdir volume
/usr/bin/hdiutil attach -readonly -nobrowse -noautoopen -quiet -mountpoint "$PWD/volume" Sample.dmg
trap '/usr/bin/hdiutil detach -quiet "$PWD/volume"' EXIT
/usr/bin/ditto volume/Sample.app Sample.app
/usr/bin/codesign --verify --deep --strict Sample.app
check_signer Sample.app
runtime=off
if printf '%s\n' "$info" | /usr/bin/grep -q '^CodeDirectory .*flags=.*runtime'; then runtime=on; fi
test "$runtime" = "$2"
exe=Sample.app/Contents/MacOS/Sample
test "$(/usr/bin/shasum -a 256 "$exe" | /usr/bin/cut -d' ' -f1)" = "$3"
frameworks=Sample.app/Contents/Frameworks
if test "$4" = none; then
    test ! -e "$frameworks" && test ! -L "$frameworks" || exit 41
else
    lib="$frameworks/libprotected.dylib"
    /usr/bin/codesign --verify --strict "$lib"
    check_signer "$lib"
    test "$(/usr/bin/shasum -a 256 "$lib" | /usr/bin/cut -d' ' -f1)" = "$4"
fi
"$exe" 0 0
"$exe" 123 456
"$exe" 4294967295 4294967295
rc=0
"$exe" 4294967296 0 || rc=$?
test "$rc" -eq 64
/usr/bin/open -n Sample.app
/bin/sleep 3
pid=$(/usr/bin/pgrep -x Sample)
test "$(/bin/ps -p "$pid" -o comm=)" = "$PWD/$exe"
kill -TERM "$pid"
/usr/bin/sw_vers -productVersion
"""


def _check_args(receipt):
    signing = receipt.get("signing")
    mode = receipt.get("link_mode")
    runtime = mode == "static" or signing == "developer_id"
    exe, lib = receipt.get("executable_sha256"), receipt.get("library_sha256")
    if (signing not in ("ad_hoc", "developer_id") or mode not in ("static", "dynamic")
            or receipt.get("hardened_runtime") is not runtime or receipt.get("dmg_signed") is not True
            or receipt.get("notarized") is not False or not isinstance(exe, str) or not SHA.fullmatch(exe)
            or "library_sha256" not in receipt or (mode == "static" and lib is not None)
            or (mode == "dynamic" and (not isinstance(lib, str) or not SHA.fullmatch(lib)))):
        raise ValueError("Rebuild the sample with signed DMG and matching runtime and library records")
    return signing, "on" if runtime else "off", exe, lib or "none"


def discard(peer):
    try:
        while peer.recv(65536):
            pass
    except OSError:
        return


def verify(tart, sample):
    receipt = _json(_read(sample.absolute(), 1 << 20))
    dmg = _read(sample.absolute().parent / "package/Sample.dmg")
    digest = _hash(dmg)
    if (receipt.get("dmg_sha256") != digest or receipt.get("status") != "packaged"
            or receipt.get("host") != {"matched": 25, "invalid_rejected": 5}):
        raise ValueError("Expected a host-verified Sample.dmg and matching sample.json")
    name = "antirea-test-" + uuid.uuid4().hex[:12]

    env = {**os.environ, "TART_NO_AUTO_PRUNE": "1"}

    def run(*args, timeout=90, data=None):
        return subprocess.run([tart, *args], capture_output=True, input=data, env=env,
                              timeout=timeout, check=True).stdout.decode().strip()

    def guest(command, *args):
        return run("exec", name, "/bin/sh", "-ec", command, "sample-check", *args, timeout=210)

    run("clone", "tahoe-base", name)
    try:
        run("set", name, "--cpu", "4", "--memory", "8192")
        vm, sink = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        with vm, sink:
            # No shared folder or network backend. The peer only discards Ethernet frames.
            threading.Thread(target=discard, args=(sink,), daemon=True).start()
            proc = subprocess.Popen([tart, "run", "--no-graphics", "--no-audio", "--no-clipboard",
                                     "--no-usb-accessories", f"--net-fd={vm.fileno()}", name],
                                    pass_fds=(vm.fileno(),), stdin=subprocess.DEVNULL, stdout=sys.stderr, env=env)
            vm.close()
            try:
                deadline = time.monotonic() + 240
                while time.monotonic() < deadline and proc.poll() is None:
                    try:
                        if run("exec", name, "/usr/bin/uname", "-m", timeout=10) == "arm64":
                            break
                    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                        pass
                    time.sleep(2)
                else:
                    raise RuntimeError("No arm64 Tart guest agent available")
                guest(ISOLATION + "umask 077; mkdir /private/tmp/antirea-check")
                args = _check_args(receipt)
                run("exec", "-i", name, "/bin/sh", "-ec",
                    "cd /private/tmp/antirea-check; /bin/cat > Sample.dmg", data=dmg)
                if guest("/usr/bin/shasum -a 256 /private/tmp/antirea-check/Sample.dmg").split()[0] != digest:
                    raise ValueError("Transferred image changed")
                lines = guest(ISOLATION + CHECK, *args).splitlines()
                cases = [(0, 0), (123, 456), (4294967295, 4294967295)]
                if lines[:-1] != [str(expected(*pair)) for pair in cases]:
                    raise ValueError("Unexpected guest results")
                return {"status": "sample_verified", "macos": lines[-1], "architecture": "arm64",
                        "dmg_sha256": digest, "matched": len(cases), "invalid_rejected": 1,
                        "launch_services": "running_after_3s", "signing": receipt["signing"],
                        "link_mode": receipt["link_mode"], "hardened_runtime": receipt["hardened_runtime"],
                        "dmg_signed": receipt["dmg_signed"], "notarized": receipt["notarized"],
                        "executable_sha256": receipt["executable_sha256"], "library_sha256": receipt["library_sha256"],
                        "network": "discard", "shared_folders": False}
            finally:
                if proc.poll() is None:
                    try:
                        run("stop", name, "--timeout", "20", timeout=40)
                        proc.wait(timeout=30)
                    finally:
                        if proc.poll() is None:
                            proc.terminate()
                            proc.wait(timeout=20)
    finally:
        run("delete", name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sample", type=Path, help="Trusted sample.json from scripts.build_macos_sample")
    parser.add_argument("--tart", default="tart")
    args = parser.parse_args()
    print(json.dumps(verify(args.tart, args.sample), indent=2))
