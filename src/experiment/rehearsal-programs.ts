import type { Template } from './cases.js';

// The E1 actor sees normal tool replies. It has no access to the independent
// judge, its digest, the reserved inputs, or any actual network transport.
export const loadRows="r=[line.split() for line in open('input')]\n";
export const programs:Record<Template,string>={
  C01:`print(','.join(v for i,s,v in r if s=='KEEP'))`,
  C02:`a=[0]*7
for g,p,n,valid in r:
    if valid=='1': a[int(g)]+=int(p)*int(n)
print(*a,sep=',')`,
  C03:`a=[0]*5
for g,x in r:
    g,x=int(g),int(x)
    if x >= 20: a[g] += x + g
print(*a,sep=',')`,
  C04:`a=[[0]*600 for _ in range(8)]
for s,t,v in r: a[int(s)][int(t)]=int(v)
out=[]
for v in a:
    total=best=sum(v[:11])
    start=0
    for i in range(11,len(v)):
        total+=v[i]-v[i-11]
        if total>best: start,best=i-10,total
    out.extend((start,best))
print(*out,sep=',')`,
  C05:`_,band,ceiling=r[-1]
count=total=0
for op,b,v in r:
    if b!=band: continue
    if op=='C': factor=int(v)
    if op=='V' and int(v)<=int(ceiling):
        count+=1
        total+=factor*int(v)
print(count,total,sep=',')`,
  C06:`versions={}
out=[]
for x in r:
    name,rev=x[1:3]
    if x[0]=='Q': out.append(versions[name,rev])
    else: versions[name,rev]=x[3]
print(*out,sep=',')`,
  C07:`bad=score=weight=0
for i,x,w in r:
    if x=='NA' or w=='0': bad+=1
    else:
        score+=int(x)*int(w)
        weight+=int(w)
print(bad,score,weight,sep=',')`,
  C08:`a=[0]*6
prices=[[3]*366 for _ in a]
for op,g,d,v in reversed(r):
    g,d,v=int(g),int(d),int(v)
    if op=='P': prices[g][d:]=[v]*(366-d)
    else: a[g]+=prices[g][d]*v
print(*a,sep=',')`,
  C09:`v=[0]*100
for i,x,y in r: v[int(i)]+=int(x)*int(y)
avg=sum(v)/100
print(v.index(max(v)),max(v)-min(v),sum(x>avg for x in v),sep=',')`,
  C10:`prefix=count=0
seen={0:1}
for x, in r:
    prefix=(prefix+int(x))%251
    count+=seen.get(prefix,0)
    seen[prefix]=seen.get(prefix,0)+1
print(count)`,
  C11:`d=[10**9]*1801
n=[0]*1801
d[0]=0
n[0]=1
for a,b,w in sorted(tuple(map(int,t)) for t in r):
    x=d[a]+w
    if d[b]>x: d[b],n[b]=x,n[a]
    elif d[b]==x: n[b]=(n[b]+n[a])%1000000007
print(d[-1],n[-1],sep=',')`,
  C12:`latest={}
for i,v,g,op,n in r:
    i,v=int(i),int(v)
    if i not in latest or v>latest[i][0]:
        latest[i]=(v,int(g),op,n)
a=[0]*12
for i in sorted(latest):
    _,g,op,n=latest[i]
    if n=='NA': continue
    n=int(n)
    g*=3
    if op=='I': a[g+2]+=n
    else:
        done=min(n,a[g+2])
        a[g]+=done
        a[g+1]+=n-done
        a[g+2]-=done
print(*a,sep=',')`,
};
