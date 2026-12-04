#!/usr/bin/env python3
"""Measure first high-canonical kernel RIP in the Microsoft boot chain using QEMU gdbstub."""
import subprocess, time, sys, json
sys.path.insert(0, 'vm')
from gdbclient import Gdb

QEMU = r'C:\Program Files\qemu\qemu-system-x86_64.exe'
FW = 'C:/Program Files/qemu/share/edk2-x86_64-code.fd'
WIN = 'C:/Users/Administrator/repos/chily/vm/windows-ref.vhd'
STDESP = 'C:/Users/Administrator/repos/chily/vm/esp-std.vhd'

args = [
    QEMU, '-M', 'q35', '-cpu', 'max', '-smp', '2', '-m', '4096', '-accel', 'tcg', '-snapshot',
    '-drive', f'if=pflash,format=raw,readonly=on,file={FW}',
    '-drive', f'if=none,id=esp,file={STDESP},format=vpc',
    '-device', 'ide-hd,drive=esp,bus=ide.0,bootindex=1',
    '-drive', f'if=none,id=win,file={WIN},format=vpc',
    '-device', 'virtio-blk-pci,drive=win,bootindex=2',
    '-netdev', 'user,id=n0', '-device', 'e1000,netdev=n0',
    '-display', 'none', '-serial', 'file:vm/std-probe-serial.log',
    '-monitor', 'none', '-gdb', 'tcp::1235'
]
p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
t0 = time.time()
result = {'kernel_rip_time': None, 'rip': None, 'error': None}
try:
    g = None
    while time.time() - t0 < 15 and g is None:
        try:
            g = Gdb()
        except Exception:
            time.sleep(.3)
    if g is None:
        raise RuntimeError('gdbstub unavailable')
    while time.time() - t0 < 300:
        try:
            try:
                g.stop()
            except Exception:
                pass
            r = g.regs()
            rip = r['rip']
            if 0xffff000000000000 <= rip < 0xffffffffffffffff:
                result['kernel_rip_time'] = time.time() - t0
                result['rip'] = hex(rip)
                break
            try:
                g.s.sendall(b'$c#63')
            except Exception:
                pass
        except Exception:
            pass
        time.sleep(.4)
finally:
    p.terminate()
    try:
        p.wait(4)
    except subprocess.TimeoutExpired:
        p.kill()
json.dump(result, open('vm/std-handoff-probe.json', 'w'), indent=2)
print(result, flush=True)
