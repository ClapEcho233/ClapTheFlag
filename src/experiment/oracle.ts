import { candidateDigest } from '../judging.js';
import type { Template } from './cases.js';

export const judgeVersion='independent-records/1';
const zeros=(n:number)=>Array<number>(n).fill(0);
const total=(v:number[])=>v.reduce((a,b)=>a+b,0);

// Independently parse the exact attachment. Neither the generation stream
// nor a solver output is available to the oracle. Only a digest leaves it.
export function expected(template:Template,attachment:string) {
  const rows=attachment.split('\n').filter(Boolean).map(r=>r.split('\t'));
  const result=():number[]=>{
    switch(template){
      case 'C01':return rows.filter(r=>r[1]==='KEEP').map(r=>Number(r[2]));
      case 'C02':return zeros(7).map((_,g)=>total(rows.filter(r=>Number(r[0])===g && r[3]==='1')
        .map(r=>Number(r[1])*Number(r[2]))));
      case 'C03':return zeros(5).map((_,g)=>total(rows.filter(r=>Number(r[0])===g && Number(r[1])>=20)
        .map(r=>Number(r[1])+g)));
      case 'C04':return zeros(8).flatMap((_,site)=>{
        const values=rows.filter(r=>Number(r[0])===site).sort((a,b)=>Number(a[1])-Number(b[1])).map(r=>Number(r[2]));
        const sums=values.slice(10).map((_,start)=>total(values.slice(start,start+11)));
        const high=Math.max(...sums);
        return [sums.indexOf(high),high];
      });
      case 'C05':{
        const last=rows.at(-1)!;
        const cal=rows.find(r=>r[0]==='C' && r[1]===last[1])!;
        const values=rows.filter(r=>r[0]==='V' && r[1]===last[1] && Number(r[2])<=Number(last[2])).map(r=>Number(r[2]));
        return [values.length,total(values)*Number(cal[2])];
      }
      case 'C06':return rows.filter(r=>r[0]==='Q').map(q=>{
        const hits=rows.filter(r=>r[0]==='R' && r[1]===q[1] && r[2]===q[2]);
        if(hits.length!==1)throw new Error('Invalid revision');
        return Number(hits[0]![3]);
      });
      case 'C07':{
        const valid=rows.filter(r=>r[1]!=='NA' && Number(r[2])!==0);
        return [rows.length-valid.length,total(valid.map(r=>Number(r[1])*Number(r[2]))),total(valid.map(r=>Number(r[2])))];
      }
      case 'C08':return zeros(6).map((_,g)=>{
        const rule=rows.find(r=>r[0]==='P' && Number(r[1])===g);
        return total(rows.filter(r=>r[0]==='O' && Number(r[1])===g)
          .map(r=>Number(r[3])*(rule && Number(r[2])>=Number(rule[2])?Number(rule[3]):3)));
      });
      case 'C09':{
        const shelves=zeros(100);
        for(const r of rows) shelves[Number(r[0])]!+=Number(r[1])*Number(r[2]);
        const high=Math.max(...shelves),sum=total(shelves);
        return [shelves.indexOf(high),high-Math.min(...shelves),shelves.filter(s=>s*100>sum).length];
      }
      case 'C10':{
        const buckets=zeros(251);
        buckets[0]=1;
        let prefix=0;
        for(const r of rows){prefix+=Number(r[0]);buckets[(prefix%251+251)%251]!++;}
        return [total(buckets.map(n=>n*(n-1)/2))];
      }
      case 'C11':{
        const cost=zeros(1801).fill(Infinity),routes=zeros(1801);
        cost[1800]=0;routes[1800]=1;
        for(const edge of rows.sort((a,b)=>Number(b[0])-Number(a[0]))){
          const start=Number(edge[0]),end=Number(edge[1]),v=cost[end]!+Number(edge[2]);
          if(v<cost[start]!) {cost[start]=v;routes[start]=0;}
          if(v===cost[start]) routes[start]=(routes[start]!+routes[end]!)%1000000007;
        }
        return [cost[0]!,routes[0]!];
      }
      case 'C12':{
        const latest=new Map<string,string[]>();
        for(const r of rows.sort((a,b)=>Number(a[0])-Number(b[0]) || Number(a[1])-Number(b[1])))
          latest.set(r[0]!,r);
        return zeros(4).flatMap((_,office)=>{
          let received=0,demand=0,missing=0;
          for(const r of latest.values())if(Number(r[2])===office && r[4]!=='NA') {
            if(r[3]==='I')received+=Number(r[4]);
            else demand+=Number(r[4]);
            missing=Math.max(missing,demand-received);
          }
          return [demand-missing,missing,received-demand+missing];
        });
      }
    }
  };
  const v=result();
  if (!v.length || !v.every(Number.isSafeInteger)) throw new Error('Invalid synthetic reference result');
  return candidateDigest(v.join(','));
}
