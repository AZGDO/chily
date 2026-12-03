#!/usr/bin/env python3
"""Measure firmware power-on -> Windows kernel handoff latency for chily.

Method: start QEMU with the reference VHD; watch the serial log for the
final handoff marker ("calling KiSystemStartup") and for the first chily
banner. Reports firmware time, loader time and total. The guest clock is
not involved; all timestamps are host wall-clock.
"""
import os, subprocess, sys, time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG = os.path.join(REPO, "vm", "chily-ref-serial.log")
QEMU = r"C:\qemu-portable\qemu-system-x86_64.exe"

def run_once(timeout=30):
    for _ in range(40):
        try:
            os.remove(LOG)
            break
        except OSError:
            time.sleep(0.1)
    subprocess.run(["powershell.exe","-NoProfile","-Command","Get-Process qemu-system-x86_64 -ErrorAction SilentlyContinue | Stop-Process -Force"],capture_output=True)
    time.sleep(0.5)
    args = [QEMU, "-machine", "q35", "-m", "4096",
            "-drive", "if=pflash,format=raw,readonly=on,file=C:/qemu-portable/share/edk2-x86_64-code.fd",
            "-drive", "file=" + os.path.join(REPO, "vm", "windows-ref.vhd").replace("/", "\\") + ",format=vpc,if=ide",
            "-display", "none",
            "-serial", "file:" + LOG.replace("/", "\\"),
            "-no-reboot"]
    t0 = time.perf_counter()
    proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    banner = handoff = bootstart = None
    end = t0 + timeout
    while time.perf_counter() < end:
        try:
            with open(LOG, "rb") as f:
                text = f.read().decode(errors="replace")
        except OSError:
            text = ""
        now = time.perf_counter() - t0
        if bootstart is None and "BdsDxe: starting Boot0001" in text:
            bootstart = now
        if banner is None and "CHILY boot manager" in text:
            banner = now
        if handoff is None and "calling KiSystemStartup" in text:
            handoff = now
            break
        time.sleep(0.005)
    proc.kill()
    try: proc.wait(timeout=5)
    except Exception: pass
    return bootstart, banner, handoff

def main():
    runs = []
    for i in range(3):
        r = run_once()
        print("run", i + 1, r)
        runs.append(r)
    valid = [r for r in runs if r[2] is not None]
    if not valid:
        print("NO HANDOFF OBSERVED")
        return 1
    for label, idx in [("poweron_to_bootstart", 0), ("poweron_to_loader", 1), ("poweron_to_kernel_handoff", 2)]:
        vals = [r[idx] for r in valid if r[idx] is not None]
        if vals:
            print("%s: min=%.3fs mean=%.3fs" % (label, min(vals), sum(vals) / len(vals)))
    if all(r[0] is not None and r[2] is not None for r in valid):
        stages = [r[2] - r[0] for r in valid]
        print("bootstart_to_kernel_handoff: min=%.3fs mean=%.3fs" % (min(stages), sum(stages) / len(stages)))
    return 0

if __name__ == "__main__":
    sys.exit(main())
