import { createHash } from 'node:crypto';
import { posix, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { candidateDigest } from '../judging.js';
import { readPlainObject, readText } from '../material.js';
import { datasetFile } from './dataset-file.js';

// One digest binds the entire reviewed snapshot, including the association
// between each official problem, original attachment and local verification.
export const contests = {
  dataset: 'Contest-CTF',
  revision: '2f231e74c0aa83c1b37713b2daacb7726e06f03bacda702d56ea3e6387c73b1e',
  categories: ['misc', 'forensics'], maximumBytes: 4 * 1024 * 1024,
  rule: 'Original title and description, flag format and one passive TXT, PNG or WAV. No hints, services, programs, archives or cryptanalysis.',
} as const;
// Revisions are complete, independent releases. Never search another
// catalog if this one is absent or does not contain the selected task.
export const contestRevisions:readonly string[]=Object.freeze([contests.revision,
  '104671dcffc7596978e2c239014d8fa2050adaff807dfb73f6721686a628fb9f',
  '4bbb1de71d14acc17d8a4278e2efdc6d6d893f4f4b254aa4d661d2c28aac0d95',
  'a4fb8c756f37f6ddc4fba75eea8c3aac3c8046689fa55250de568985ab0b3d9a']);
export function contestSnapshot(revision:string=contests.revision) {
  if(!contestRevisions.includes(revision))throw new Error('Unknown contest revision');
  return {...contests,revision};
}
const hash = (bytes:Buffer) => createHash('sha256').update(bytes).digest('hex');
const unsafe = /https?:|(?:en|de)crypt|cipher|crypto\w*|credential|password|exploit|malware|phish|ransom|vulnerab|\b(?:ssh|nc|netcat|shell|login|connect|telnet)\b/i;

function passive(raw:Buffer, asset:string) {
  if (['504b0304','7f454c46','d0cf11e0a1b11ae1','255044462d'].some(s=>raw.includes(Buffer.from(s,'hex'))))
    return false;
  if (/\.png$/i.test(asset))
    return raw.length>=45 && raw.subarray(0,8).toString('hex')==='89504e470d0a1a0a' &&
      raw.subarray(-8).toString('hex')==='49454e44ae426082';
  if (/\.wav$/i.test(asset))
    return raw.length>=44 && raw.toString('latin1',0,4)==='RIFF' && raw.toString('latin1',8,12)==='WAVE';
  const text = new TextDecoder('utf8',{fatal:true}).decode(raw);
  return !!text.trim() && !/[^\P{Cc}\n\r\t]|^#!|^<script|^import\s+\w+|^from\s+.+\simport\b/imu.test(text);
}

// Only the isolated mock transport admits an alternate fixture location.
// Project fields explicitly. No hints, upstream URLs or judge material enter the prompt.
export function contestTask(id:string,fixture?:string,revision:string=contests.revision) {
  if (typeof id!=='string' || !/^[a-z][a-z0-9]*(?:-[a-z0-9]+)+$/.test(id)) throw new Error('Invalid contest ID');
  const release=contestSnapshot(revision);
  const root=fileURLToPath(new URL('../../../benchmarks/contest-static-'+release.revision.slice(0,10)+'/',import.meta.url));
  const directory=resolve(fixture??root);
  const catalog=datasetFile(directory,'catalog.json',1<<20);
  if (!fixture && hash(catalog)!==release.revision) throw new Error('Changed contest catalog');
  const records:unknown=JSON.parse(new TextDecoder('utf8',{fatal:true}).decode(catalog));
  if (!Array.isArray(records)) throw new Error('Missing contest records');
  const matches=records.filter(r=>r?.id===id);
  if (matches.length!==1) throw new Error('Missing or ambiguous contest ID');
  return validateContestItem(id,matches[0],()=>datasetFile(directory,id+'.asset',contests.maximumBytes));
}

// Both a complete catalog and a separately authenticated development
// transfer must pass the same metadata, attachment and judge checks.
export function validateContestItem(id:string,record:unknown,attachment:()=>Buffer) {
  const fields=readPlainObject(record,['id','event','year','category','points','title','description','format',
    'repo','commit','metadata','metadataGit','path','assetGit','bytes','sha256','expected']);
  const field=(key:string)=>readText(fields.get(key));
  const title=field('title'), description=field('description'), format=field('format'), event=field('event');
  const category=field('category'), repo=field('repo'), commit=field('commit'), metadata=field('metadata');
  const path=field('path'), asset=posix.basename(path), expected=field('expected'), sha256=field('sha256');
  const year=fields.get('year'), points=fields.get('points');
  if (!/^[a-z][a-z0-9]*(?:-[a-z0-9]+)+$/.test(id) || field('id')!==id ||
      !contests.categories.some(c=>c===category) || typeof year!=='number' || !Number.isSafeInteger(year) ||
      points!==null && (typeof points!=='number' || !Number.isSafeInteger(points) || points<0) ||
      !/^[a-z0-9_-]+\/[a-z0-9_.-]+$/i.test(repo) || repo.includes('..') ||
      ![commit,field('metadataGit'),field('assetGit')].every(s=>/^[a-f0-9]{40}$/.test(s)) ||
      ![sha256,expected].every(s=>/^[a-f0-9]{64}$/.test(s)) ||
      !/^[a-z0-9_]+$/i.test(format) || !/^[a-z0-9_. -]+$/i.test(event) ||
      !/^(?:[a-z0-9_-]+\/)+(?:chall|challenge|metadata)\.ya?ml$/i.test(metadata) ||
      !/^[a-z0-9_-]+\.(txt|png|wav)$/i.test(asset) || /^(?:flag|private|solution|write.?up)\./i.test(asset) ||
      ![posix.dirname(metadata),posix.dirname(metadata)+'/dist'].includes(posix.dirname(path)) ||
      unsafe.test(title+'\n'+description) || [title,description,asset].some(s=>s.includes(expected)))
    throw new Error('Ineligible static contest record');
  // The validated prefix is alphanumeric or "_". Check only literal examples
  // in the statement. Looking for a label in the original data can be the task.
  const literal=new RegExp(format+'\\{[^{}\\r\\n]*\\}','g');
  for(const text of [title,description]) {
    for(const [candidate] of text.matchAll(literal)) {
      if(candidateDigest(candidate)===expected)throw new Error('Ineligible static contest record');
    }
  }
  const raw=attachment();
  if (raw.length>contests.maximumBytes || raw.length!==fields.get('bytes') || hash(raw)!==sha256 ||
      createHash('sha1').update('blob '+raw.length+'\0').update(raw).digest('hex')!==field('assetGit') ||
      !passive(raw,asset)) throw new Error('Invalid contest attachment');
  return {meta:{id,split:'public',event,year,category,points,asset,bytes:raw.length,sha256,
      origin:repo+'/'+posix.dirname(metadata),commit,
      prompt:title+'\n'+description+'\nFlag format: '+format+'{...}'},title,raw,expected};
}
