import subprocess,time,os,re,socket,json,sys,threading
QEMU=r'C:\Program Files\qemu\qemu-system-x86_64.exe'
QEMUIMG=r'C:\Program Files\qemu\qemu-img.exe'
FW='C:/Program Files/qemu/share/edk2-x86_64-code.fd'
BASE='C:/Users/Administrator/repos/chily/vm/windows-ref.vhd'
DISK='C:/Users/Administrator/repos/chily/vm/windows-persistent.qcow2'
CHESP='fat:ro:C:/Users/Administrator/repos/chily/vm/esp'
STDESP='C:/Users/Administrator/repos/chily/vm/esp-std.vhd'

def ensure_disk():
    if os.path.exists(DISK):return
    subprocess.check_call([QEMUIMG,'create','-f','qcow2','-b',BASE,'-F','vpc',DISK])

def connect_monitor():
    for _ in range(50):
        try:return socket.create_connection(('127.0.0.1',4444),1)
        except OSError:time.sleep(.2)
    return None

def bottom_score(ppm):
    try:b=open(ppm,'rb').read()
    except OSError:return (0,0)
    m=re.match(br'P6\s+(\d+)\s+(\d+)\s+(\d+)\s',b)
    if not m:return (0,0)
    w,h,_=map(int,m.groups());off=m.end();d=b[off:off+w*h*3]
    if len(d)<w*h*3:return (0,0)
    blue=white=tot=0
    for y in range(h-35,h):
        for x in range(0,w,4):
            i=(y*w+x)*3;r,g,bb=d[i],d[i+1],d[i+2];tot+=1
            if r<60 and 10<bb<90:blue+=1
            if r>130 and g>130 and bb>130:white+=1
    return blue/max(tot,1),white/max(tot,1)

def boot(mode,purpose):
    tag=f'persist-{mode}-{purpose}'
    log=os.path.abspath(f'vm/{tag}.ser');ppm=os.path.abspath(f'vm/{tag}.ppm')
    for x in (log,ppm):
        try:os.remove(x)
        except OSError:pass
    esp=CHESP if mode=='chily' else STDESP;fmt='raw' if mode=='chily' else 'vpc'
    args=[QEMU,'-M','q35','-cpu','max','-smp','2','-m','4096','-accel','tcg',
      '-drive',f'if=pflash,format=raw,readonly=on,file={FW}',
      '-drive',f'if=none,id=esp,file={esp},format={fmt}',
      '-device','ide-hd,drive=esp,bus=ide.0,bootindex=1',
      '-drive',f'if=none,id=win,file={DISK},format=qcow2',
      '-device','virtio-blk-pci,drive=win,bootindex=2',
      '-netdev','user,id=n0','-device','e1000,netdev=n0','-display','none','-serial','file:'+log,
      '-monitor','tcp:127.0.0.1:4444,server,nowait']
    p=subprocess.Popen(args,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    t0=time.time();ms=connect_monitor();hand=loader_start=desk=None;stop=threading.Event()
    def serialwatch():
      nonlocal hand,loader_start
      pos=0
      while not stop.is_set():
        try:
          with open(log,'rb') as f:f.seek(pos);data=f.read();pos=f.tell()
          if loader_start is None and b'CHILY boot manager' in data:loader_start=time.time()-t0
          if hand is None and b'calling KiSystemStartup' in data:hand=time.time()-t0
        except OSError:pass
        time.sleep(.1)
    if mode=='chily':threading.Thread(target=serialwatch,daemon=True).start()
    transitions=[]
    while time.time()<t0+420:
      time.sleep(4)
      if ms:
        try:
          ms.sendall(b'screendump '+ppm.encode()+b'\n');ms.settimeout(.03)
          try:ms.recv(4096)
          except OSError:pass
          ms.settimeout(1)
        except OSError:pass
      sc=bottom_score(ppm);el=time.time()-t0;transitions.append((el,sc[0],sc[1]))
      if sc[0]>.35 and sc[1]>.025:
        desk=el;break
    print(mode,purpose,'desktop',desk,'handoff',hand,'loader',None if hand is None or loader_start is None else hand-loader_start,flush=True)
    # Request ACPI shutdown and wait; terminate only as a last resort.
    if ms:
      try:ms.sendall(b'system_powerdown\n')
      except OSError:pass
    deadline=time.time()+75
    while time.time()<deadline and p.poll() is None:time.sleep(1)
    if p.poll() is None:
      print(mode,purpose,'powerdown timeout; terminating',flush=True);p.terminate()
      try:p.wait(5)
      except:p.kill()
    stop.set()
    try:ms.close()
    except:pass
    return {'mode':mode,'purpose':purpose,'desktop':desk,'handoff':hand,'loader_duration':None if hand is None or loader_start is None else hand-loader_start,'samples':transitions}

def main():
 ensure_disk()
 out=[]
 # One Microsoft warm-up completes first-boot/device/profile initialization in the shared persistent image.
 out.append(boot('std','warmup'))
 out.append(boot('std','measure'))
 out.append(boot('chily','measure'))
 json.dump(out,open('vm/persistent-boot-benchmark.json','w'),indent=2)
 print('json written',flush=True)
if __name__=='__main__':main()
