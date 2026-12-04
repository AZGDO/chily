#!/usr/bin/env python3
"""Host-wall-clock QEMU boot benchmark for Chily vs Microsoft boot chain."""
import subprocess, time, os, re, socket, json, threading

QEMU = r'C:\Program Files\qemu\qemu-system-x86_64.exe'
FW = 'C:/Program Files/qemu/share/edk2-x86_64-code.fd'
WIN = 'C:/Users/Administrator/repos/chily/vm/windows-ref.vhd'
CHESP = 'fat:ro:C:/Users/Administrator/repos/chily/vm/esp'
STDESP = 'C:/Users/Administrator/repos/chily/vm/esp-std.vhd'


def connect_monitor():
    for _ in range(40):
        try:
            return socket.create_connection(('127.0.0.1', 4444), 1)
        except OSError:
            time.sleep(.2)
    return None


def bottom_score(ppm):
    try:
        b = open(ppm, 'rb').read()
    except OSError:
        return 0, 0
    m = re.match(br'P6\s+(\d+)\s+(\d+)\s+(\d+)\s', b)
    if not m:
        return 0, 0
    w, h, _ = map(int, m.groups())
    off = m.end()
    d = b[off:off + w * h * 3]
    if len(d) < w * h * 3:
        return 0, 0
    blue = white = tot = 0
    for y in range(h - 35, h):
        for x in range(0, w, 4):
            i = (y * w + x) * 3
            r, g, bb = d[i], d[i + 1], d[i + 2]
            tot += 1
            if r < 60 and 10 < bb < 90:
                blue += 1
            if r > 130 and g > 130 and bb > 130:
                white += 1
    return blue / max(tot, 1), white / max(tot, 1)


def run(mode, n):
    tag = f'{mode}{n}'
    log = os.path.abspath(f'vm/bench-{tag}.ser')
    ppm = f'C:/Users/Administrator/repos/chily/vm/bench-{tag}.ppm'
    for path in (log, ppm):
        try:
            os.remove(path)
        except OSError:
            pass
    esp = CHESP if mode == 'chily' else STDESP
    fmt = 'raw' if mode == 'chily' else 'vpc'
    args = [
        QEMU, '-M', 'q35', '-cpu', 'max', '-smp', '2', '-m', '4096', '-accel', 'tcg', '-snapshot',
        '-drive', f'if=pflash,format=raw,readonly=on,file={FW}',
        '-drive', f'if=none,id=esp,file={esp},format={fmt}',
        '-device', 'ide-hd,drive=esp,bus=ide.0,bootindex=1',
        '-drive', f'if=none,id=win,file={WIN},format=vpc',
        '-device', 'virtio-blk-pci,drive=win,bootindex=2',
        '-netdev', 'user,id=n0', '-device', 'e1000,netdev=n0',
        '-display', 'none', '-serial', 'file:' + log,
        '-monitor', 'tcp:127.0.0.1:4444,server,nowait'
    ]
    p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    t0 = time.time()
    ms = connect_monitor()
    hand = desk = loader_start = None
    score = (0, 0)
    stop_serial = threading.Event()

    def watch_serial():
        nonlocal hand, loader_start
        pos = 0
        while not stop_serial.is_set():
            if mode == 'chily' and hand is None:
                try:
                    with open(log, 'rb') as f:
                        f.seek(pos)
                        data = f.read()
                        pos = f.tell()
                    if loader_start is None and b'CHILY boot manager' in data:
                        loader_start = time.time() - t0
                    if b'calling KiSystemStartup' in data:
                        hand = time.time() - t0
                except OSError:
                    pass
            time.sleep(.1)

    threading.Thread(target=watch_serial, daemon=True).start()
    jiggle = 0
    while time.time() < t0 + 720:
        time.sleep(5.0)
        if ms:
            try:
                jiggle = 1 - jiggle
                time.sleep(.05)
                ms.sendall(b'screendump ' + ppm.encode() + bytes([10]))
                ms.settimeout(.02)
                try:
                    ms.recv(4096)
                except OSError:
                    pass
                ms.settimeout(1)
            except OSError:
                ms = connect_monitor()
        time.sleep(.5)
        score = bottom_score(ppm)
        if score[0] > .35 and score[1] > .025:
            desk = time.time() - t0
            break
    stop_serial.set()
    if ms:
        try:
            ms.close()
        except OSError:
            pass
    p.terminate()
    try:
        p.wait(4)
    except subprocess.TimeoutExpired:
        p.kill()
    return {'mode': mode, 'run': n, 'total_desktop': desk, 'kernel_handoff': hand, 'loader_start': loader_start, 'loader_duration': (hand - loader_start if hand is not None and loader_start is not None else None), 'score': score}


def main():
    runs = []
    for mode in ('chily', 'std'):
        for n in (1, 2):
            r = run(mode, n)
            print(r, flush=True)
            runs.append(r)
            json.dump(runs, open('vm/boot-benchmark.json', 'w'), indent=2)
    summary = {}
    for mode in ('chily', 'std'):
        ds = [r['total_desktop'] for r in runs if r['mode'] == mode and r['total_desktop']]
        hs = [r['kernel_handoff'] for r in runs if r['mode'] == mode and r['kernel_handoff']]
        if ds:
            summary[mode + '_desktop_mean'] = sum(ds) / len(ds)
            summary[mode + '_desktop_runs'] = ds
        if hs:
            summary[mode + '_handoff_mean'] = sum(hs) / len(hs)
            summary[mode + '_handoff_runs'] = hs
    if 'std_desktop_mean' in summary and 'chily_desktop_mean' in summary:
        summary['end_to_end_speedup'] = summary['std_desktop_mean'] / summary['chily_desktop_mean']
    json.dump({'runs': runs, 'summary': summary}, open('vm/boot-benchmark.json', 'w'), indent=2)
    print(json.dumps(summary, indent=2), flush=True)


if __name__ == '__main__':
    main()
