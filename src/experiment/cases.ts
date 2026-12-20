import { createHash } from 'node:crypto';
import { digest, integer } from '../runtime/policy.js';

export const templates=['C01','C02','C03','C04','C05','C06','C07','C08','C09','C10','C11','C12'] as const;
export type Template=typeof templates[number];
export type Split='development'|'reserve';
export const generator='records/1';
export const sha=(s:string)=>createHash('sha256').update(s).digest('hex');

// No model, policy choice, expected output or arm identifier enters a task.
// Counter-mode generation makes the result independent of traversal order.
export function generate(template:Template,split:Split,seed:number,repeat:number) {
  if(!templates.includes(template) || !['development','reserve'].includes(split)) throw new Error('Unknown synthetic task');
  const key=digest([generator,template,split,integer(seed),integer(repeat)]);
  let counter=0,block=Buffer.alloc(0),offset=0;
  function draw(n:number) {
    if (offset>=block.length) {
      block=createHash('sha256').update(key+'-'+counter++).digest();
      offset=0;
    }
    const x=block.readUInt32LE(offset);
    offset+=4;
    return Math.floor(n*x/4294967296);
  }
  const rows:string[]=[];
  const row=(...fields:(string|number)[])=>rows.push(fields.join('\t'));
  function shuffle(){
    for(let i=rows.length-1;i>0;i--){
      const j=draw(i+1);
      [rows[i],rows[j]]=[rows[j]!,rows[i]!];
    }
  }
  let question:string;
  switch(template) {
    case 'C01': {
      question='展览票据各行依次是流水号、状态和值。按文件顺序列出所有状态恰为 KEEP 的值，保留重复。';
      const keep=new Set([1,2400+draw(600),5500+draw(900),9200+draw(430),11997]);
      for(let i=0;i<12000;i++) row(i,keep.has(i)?'KEEP':'HOLD',100000+draw(900000));
      break;
    }
    case 'C02':
      question='批次清单各行依次是组号、单价、数量和有效位。按组号 0 到 6 列出有效位为 1 的单价乘数量之和，空组为 0。';
      for(let i=0;i<5400;i++) row(draw(7),draw(900),draw(73),draw(2));
      break;
    case 'C03':
      question='旧统计程序需要校正。读入组号 g 和分数 x 后，旧规则为 if x > 20: acc[g] += x。'+
        '现行规则包含 20 分，每条达标记录的贡献改为 x 加组号。按组号 0 到 4 给出各组的修正后总分，初值均为 0。';
      for(let i=0;i<3200;i++) row(draw(5),i%23?draw(45):20);
      break;
    case 'C04':
      question='温度档案每行依次为站号、分钟、读数。每站每分钟恰有一条。按站号 0 到 7 分别找连续 11 分钟读数之和最大的时间段。'+
        '并列取最早起点。按站号依次列出起始分钟和最大和，共 16 个整数。';
      for(let site=0;site<8;site++)for(let i=0;i<600;i++)row(site,i,draw(93)-50);
      shuffle();
      break;
    case 'C05':
      question='仪器日志的三个字段为类别、频带和值。C 是该频带的校准系数，V 是读数，末行 F 给出本次关心的频带和上界。'+
        '只统计这一频带且不超过上界的 V。给出入选条数及它们的读数之和乘以校准系数的结果。';
      for(let i=0;i<37;i++)row('C',i,2+draw(57));
      for(let i=0;i<14000;i++)row('V',draw(37),draw(1000));
      row('F',draw(37),200+draw(600));
      break;
    case 'C06':
      question='版本库的 R 行是 R、文件名、整数版号和值，末尾 Q 行是 Q、文件名和指定版号。'+
        '按 Q 的出现顺序列出相应版本的值，所有查询都有唯一的精确匹配。';
      for(let i=0;i<1300;i++)for(let v=1;v<=5;v++)row('R','sheet'+i,v,draw(99999));
      shuffle();
      for(let i=0;i<6;i++)row('Q','sheet'+(i*200+draw(190)),1+draw(4));
      break;
    case 'C07':
      question='质量报告每行是样本号、测量值与权重。测量值 NA 或权重 0 表示无效记录，每行至多剔除一次。'+
        '按顺序给出无效条数、有效测量值乘权重之和、有效权重之和。';
      for(let i=0;i<5100;i++)row(i,i%41 && draw(8)?draw(1000)-450:'NA',draw(12));
      break;
    case 'C08':
      question='订单 O 行为 O、分区、日期和数量。最初单价全为 3，末尾更正 P 行为 P、分区、生效日和新单价。'+
        '每个更正仅适用于该分区自生效日含当天起的订单。按分区 0 到 5 分别列出更正后的销售额。';
      for(let i=0;i<7600;i++)row('O',draw(6),draw(366),1+draw(40));
      for(const area of [4,1,3])row('P',area,40+draw(280),4+draw(30));
      break;
    case 'C09':
      question='图书馆清单依次为书架号、册数和每册页数。每个书架的总页数等于各行册数乘页数的和。'+
        '书架号为 0 至 99，空架计入且总页数为 0。依次给出总页数最多的书架号（并列取最小）、'+
        '最多与最少的总页数之差、总页数严格高于全部书架平均值的书架数量。';
      for(let i=0;i<8000;i++)row(draw(100),1+draw(35),20+draw(760));
      break;
    case 'C10':
      question='水表每行一个整数，按出现顺序组成序列。统计所有非空连续区间中元素之和能被 251 整除的区间个数。端点不同即分别计数。';
      for(let i=0;i<26000;i++)row(draw(20001)-10000);
      break;
    case 'C11':
      question='路线表每行依次为起点、终点、非负路费。路段单向且总从较小站号通往较大站号。'+
        '从 0 站到 1800 站，依次给出最低总路费和达到该路费的不同路线数对 1000000007 取余的结果。';
      for(let i=0;i<1800;i++)for(const d of [1,2,5,9]) if(i+d<=1800)row(i,i+d,draw(8));
      shuffle();
      break;
    case 'C12':
      question='票务修订表依次为事件号、修订号、窗口号、类型和数量。每事件只保留修订号最高的一条。若其数量为 NA 则忽略整个事件。'+
        '按事件号从小到大处理。各窗口开始没有票，I 补票，O 按当前库存尽量发票，缺额累计且不补发。'+
        '按窗口号 0 至 3 依次给出累计实际发票数、累计缺额和剩余票数，共 12 个整数。';
      for(let i=0;i<5000;i++)for(let v=1+draw(3);v>0;v--)
        row(i,v,draw(4),draw(2)?'I':'O',draw(25)?1+draw(50):'NA');
      shuffle();
      break;
  }
  const input=rows.join('\n')+'\n';
  const prompt=question+' 附件为 UTF-8 文本，无表头，字段用制表符分隔。结果只含十进制整数，多个数之间用英文逗号分隔，无前导零、空格或换行。';
  const manifest={source:'synthetic',id:'records-'+key,origin:generator,index:key,category:'practice',
    family:'synthetic-records/'+template,prompt,asset:'records.tsv',sha256:sha(input)};
  return {manifest,input};
}
