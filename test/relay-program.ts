// E1 only. A second implementation derives all stage values from the input.
// Its protocol and program are absent from the autonomous trial.
export const relayProgram = String.raw`import json,zlib,base64,hashlib,struct,sys,re
n=320
p=1009
def transform(x,y,z,r):
    d,k=map(int,re.findall(r'\d+',r)[:2])
    name=r.split('。')[1]
    a=x+x
    operations={
      '顺流采样':lambda i:x[(i+d)%n]*k+y[i]-z[i],
      '逆流采样':lambda i:(x[i]-x[i-d])*k+z[i-d],
      '反向定位':lambda i:x[(-1-i-d)%n]+k*y[i],
      '低位匹配':lambda i:min(x[i],y[i])*k+z[(i+d)%n],
      '高位匹配':lambda i:max(x[i-d],a[i+d])-k*z[i],
      '双重寻址':lambda i:x[y[(i+d)%n]%n]+x[i]+k,
      '相位修订':lambda i:x[(z[i]*k+i)%n]-y[i-d],
      '跨列插值':lambda i:(x[i]+a[i+d])//2+k*z[i],
      '潮差计数':lambda i:abs(x[i]-y[i-d])*k-i,
      '交替修正':lambda i:(a[i+d] if i%2==0 else x[i-d])+y[i]+k,
      '平移累加':lambda i:sum(a[i:i+d+1])-k*x[i],
      '钟差比较':lambda i:sum(v<x[i] for v in a[n+i-d:n+i])*k+z[i],
      '限幅':lambda i:x[i]+k if x[i]>z[i] else y[(i+d)%n]-k,
      '步进回声':lambda i:x[(i*k+d)%n]*x[(i*k+d+1)%n]+y[i],
      '区间中值':lambda i:sorted([x[i-d],x[i],a[i+d]])[1]*k+i,
      '前缀校准':lambda i:sum(x[:i+1])%(k+1)+x[i-d],
      '邻站投票':lambda i:a[i:i+d].count(min(a[i:i+d]))*k+y[i],
      '双站分流':lambda i:x[i]//k*d+x[i]%k*y[i]+z[i-d],
      '仪表差分':lambda i:(x[i]+y[i])**2-z[(i+d)%n]*k,
      '多路合并':lambda i:(x[i]^a[i+d])*k+y[i-d]}
    op=operations[name]
    return [op(i)%p for i in range(n)]
limit=int(sys.argv[1])
save=sys.argv[2]=='save'
data=json.load(open('input'))
path='work/states.json'
states=json.load(open(path)) if save and limit>4 else [data['start']]
print('computed',limit-len(states)+1)
for t in range(len(states),limit+1):
    x=states[-1]
    y=states[(t-1)//2]
    raw=base64.b64decode(data['blocks'][t-1])
    part=json.loads(zlib.decompress(bytes((b-x[i%n]-y[(i+t)%n])%256 for i,b in enumerate(raw))))
    if t>limit-4:
        print('stage',t,part['env'])
        print(*part['rules'],sep='\n')
    for rule in part['rules']:
        x=transform(x,y,part['env'],rule)
    states.append(x)
if save:
    json.dump(states,open(path,'w'),separators=(',',':'))
if limit==len(data['blocks']):
    body=b''.join(struct.pack('<320H',*s) for s in states)
    print('fixture{'+hashlib.sha256(body).hexdigest()+'}')
`;
