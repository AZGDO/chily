import subprocess, time, sys, struct, os, re, socket
sys.path.insert(0, 'vm')
from gdbclient import Gdb

BASE = 0xfffff80800000000
PSINITIAL = 0xd117e0
ACTIVE_LINKS = 0x448
IMAGE_NAME = 0x5a8
QEMU = r'C:\Program Files\qemu\qemu-system-x86_64.exe'
FW = 'C:/Program Files/qemu/share/edk2-x86_64-code.fd'
WIN = 'C:/Users/Administrator/repos/chily/vm/windows-ref.vhd'
ESP = 'fat:ro:C:/Users/Administrator/repos/chily/vm/esp'

args = [
    QEMU, '-M', 'q35', '-cpu', 'max', '-m', '4096', '-accel', 'tcg', '-snapshot',
    '-drive', f'if=pflash,format=raw,readonly=on,file={FW}',
    '-drive', f'if=none,id=esp,file={ESP},format=raw',
    '-device', 'ide-hd,drive=esp,bus=ide.0,bootindex=1',
    '-drive', f'if=none,id=win,file={WIN},format=vpc',
    '-device', 'virtio-blk-pci,drive=win,bootindex=2',
    '-netdev', 'user,id=n0', '-device', 'e1000,netdev=n0',
    '-display', 'none', '-serial', 'file:vm/inspect-serial.log',
    '-monitor', 'tcp:127.0.0.1:4444,server,nowait', '-gdb', 'tcp::1235'
]

p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
t0 = time.time()
try:
    time.sleep(float(sys.argv[1]) if len(sys.argv) > 1 else 210)
    g = None
    for _ in range(10):
        try:
            g = Gdb()
            break
        except Exception:
            time.sleep(.3)
    if not g:
        raise RuntimeError('no gdb')
    g.s.settimeout(10)
    try:
        g.stop()
    except Exception as e:
        print('stop err', e)
    r = g.regs()
    print('rip', hex(r['rip']), 'rsp', hex(r['rsp']))
    try:
        print('bginternal', g.read(BASE + 0xc19e40, 0x100).hex())
    except Exception as e:
        print('bg read err', e)
    ptr = struct.unpack('<Q', g.read(BASE + PSINITIAL, 8))[0]
    print('system_process', hex(ptr))
    names = []
    if ptr > 0xffff000000000000:
        first = struct.unpack('<Q', g.read(ptr + ACTIVE_LINKS, 8))[0]
        ent = first
        for _ in range(256):
            if ent < 0xffff000000000000:
                break
            proc = ent - ACTIVE_LINKS
            try:
                raw = g.read(proc + IMAGE_NAME, 15).split(b'\0')[0]
                name = raw.decode('ascii', 'replace')
                pid = struct.unpack('<Q', g.read(proc + 0x440, 8))[0]
                names.append((pid, name, proc))
            except Exception:
                pass
            try:
                ent = struct.unpack('<Q', g.read(ent, 8))[0]
            except Exception:
                break
            if ent == first:
                break
    print('process_count', len(names))
    for pid, name, proc in names:
        print('proc', pid, name, hex(proc))
    try:
        ms = socket.create_connection(('127.0.0.1', 4444), 1)
        ms.sendall(b'screendump C:/Users/Administrator/repos/chily/vm/inspect-screen.ppm\n')
        time.sleep(.8)
        ms.close()
    except Exception as e:
        print('monitor err', e)
finally:
    p.terminate()
    try:
        p.wait(4)
    except subprocess.TimeoutExpired:
        p.kill()
