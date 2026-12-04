import sys,json,time
sys.path.insert(0,'bench')
import boot_wall_benchmark as b
r=b.run('chily',3)
print('FIXEDRUN',r,flush=True)
try: old=json.load(open('vm/boot-benchmark.json'))
except Exception: old={}
out={'fixed_network_build_run':r,'previous_summary':old.get('summary',old)}
json.dump(out,open('vm/boot-benchmark-fixed.json','w'),indent=2)
