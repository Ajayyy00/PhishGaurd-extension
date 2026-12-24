from pathlib import Path
p=Path(__file__).with_name('train.py')
exec(p.read_text().split('start=clock()')[0])
net=get_encoder()
print('Encoder ready',device,len(net.state_dict()))
