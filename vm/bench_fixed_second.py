import sys,json
sys.path.insert(0,'bench')
import boot_wall_benchmark as b
r=b.run('chily',4)
print('FIXEDRUN2',r,flush=True)
json.dump(r,open('vm/boot-benchmark-fixed-run2.json','w'),indent=2)
