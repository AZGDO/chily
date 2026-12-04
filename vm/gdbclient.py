import socket

class Gdb:
    def __init__(self, host='127.0.0.1', port=1235):
        self.s=socket.create_connection((host,port),timeout=5)
        self.s.settimeout(2)
        self.s.sendall(b'+')
        import time; time.sleep(0.001)
    def _sum(self,b): return sum(b)&0xff
    def _readpkt(self):
        # returns payload bytes, handles acks/checksum
        buf=b''
        while True:
            c=self.s.recv(1)
            if not c: raise EOFError('gdb eof')
            if c==b'+': continue
            if c!=b'$': continue
            break
        while True:
            c=self.s.recv(1)
            if not c: raise EOFError('gdb eof')
            if c==b'#': break
            buf+=c
        cs=self.s.recv(2)
        self.s.sendall(b'+')
        import time; time.sleep(0.001)
        if len(cs)!=2 or int(cs,16)!=self._sum(buf):
            raise ValueError(('bad checksum',buf,cs))
        return buf
    def cmd(self, s):
        b=s.encode() if isinstance(s,str) else s
        self.s.sendall(b'$'+b+b'#'+b'%02x'%self._sum(b))
        return self._readpkt()
    def noack(self):
        print('noack',self.cmd('QStartNoAckMode'))
        # after success QEMU disables ack requirement
    def stop(self):
        self.s.sendall(b'\x03')
        print('stop',self._readpkt())
    def regs(self):
        r=self.cmd('g')
        vals=[]
        hexs=r.decode()
        # x64 gdb register order: rax rbx rcx rdx rsi rdi rbp rsp r8-r15 rip eflags cs ss ds es fs gs
        for i in range(17):
            raw=hexs[i*16:(i+1)*16]
            if len(raw)<16: break
            vals.append(int.from_bytes(bytes.fromhex(raw),'little'))
        names='rax rbx rcx rdx rsi rdi rbp rsp r8 r9 r10 r11 r12 r13 r14 r15 rip'.split()
        return dict(zip(names,vals))
    def read(self,addr,n):
        out=b''
        while n:
            z=min(n,0x400)
            r=self.cmd('m%x,%x'%(addr,z))
            if r.startswith(b'E'): raise ValueError(('read err',addr,r))
            out+=bytes.fromhex(r.decode())
            addr+=z; n-=z
        return out
    def write(self,addr,data):
        h=data.hex()
        r=self.cmd('M%x,%x:%s'%(addr,len(data),h))
        if r!=b'OK': raise ValueError(('write err',addr,r))
    def wp(self,addr):
        return self.cmd('Z2,%x,8'%addr)
    def cont(self):
        self.s.sendall(b'$c#63')
        return self._readpkt()
    def detach(self):
        try: print('detach',self.cmd('D'))
        except Exception as e: print(e)

if __name__=='__main__':
    g=Gdb()
    print('attach reply',g.cmd('?'))
    print(g.regs())
