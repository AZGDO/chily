import sys
sys.path.insert(0,'bench')
import boot_wall_benchmark as b
print('STDRUN',b.run('std',9),flush=True)
