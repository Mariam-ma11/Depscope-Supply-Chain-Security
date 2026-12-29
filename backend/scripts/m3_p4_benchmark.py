import json,time,statistics
from m3_p4_validate import inspect
from test_m3_p4 import fixture,raw
for n in (100,1000,5000):
 b=raw(fixture(n));inspect(b);times=[]
 for _ in range(10):
  t=time.perf_counter();inspect(b);times.append((time.perf_counter()-t)*1000)
 print(json.dumps({'synthetic_components':n,'median_ms':round(statistics.median(times),3),'max_ms':round(max(times),3),'samples':10}))
