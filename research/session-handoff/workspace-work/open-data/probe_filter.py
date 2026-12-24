import urllib.request,json,urllib.parse
q={'dataset':'phreshphish/phreshphish','config':'default','split':'train','where':'"label" = \'benign\' AND "date" >= \'2025-07-01\' AND "date" <= \'2025-09-08\'','offset':0,'length':10}
with urllib.request.urlopen('https://datasets-server.huggingface.co/filter?'+urllib.parse.urlencode(q),timeout=60) as r:
 d=json.load(r)
 print('total',d.get('num_rows_total'),'partial',d.get('partial'),'lengths',[(len(x['row']['html']),x.get('truncated_cells')) for x in d.get('rows',[])])
