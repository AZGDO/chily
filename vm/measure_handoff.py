import subprocess,time,os,sys
QEMU=r'C:\Program Files\qemu\qemu-system-x86_64.exe';FW='C:/Program Files/qemu/share/edk2-x86_64-code.fd';WIN='C:/Users/Administrator/repos/chily/vm/windows-ref.vhd';ESP='fat:ro:C:/Users/Administrator/repos/chily/vm/esp'
rows=[]
for n in range(int(sys.argv[1]) if len(sys.argv)>1 else 3):
 log=os.path.abspath(f'vm/handoff-{n}.ser')
 try:os.remove(log)
 except:pass
 args=[QEMU,'-M','q35','-cpu','max','-smp','2','-m','4096','-accel','tcg','-snapshot','-drive',f'if=pflash,format=raw,readonly=on,file={FW}','-drive',f'if=none,id=esp,file={ESP},format=raw','-device','ide-hd,drive=esp,bus=ide.0,bootindex=1','-drive',f'if=none,id=win,file={WIN},format=vpc','-device','virtio-blk-pci,drive=win,bootindex=2','-netdev','user,id=n0','-device','e1000,netdev=n0','-display','none','-serial','file:'+log]
 p=subprocess.Popen(args,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);t0=time.time();start=hand=None
 while time.time()<t0+15:
  try:d=open(log,'rb').read()
  except:d=b''
  if start is None and b'CHILY boot manager' in d:start=time.time()-t0
  if b'calling KiSystemStartup' in d:hand=time.time()-t0;break
  time.sleep(.03)
 p.terminate()
 try:p.wait(2)
 except:p.kill()
 rows.append((start,hand,None if start is None or hand is None else hand-start))
 print(rows[-1],flush=True)
print('mean loader',sum(x[2] for x in rows if x[2])/sum(1 for x in rows if x[2]))
