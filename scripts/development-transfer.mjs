// Use only under the ordinary, isolated account. Nothing on stdin is logged.
import { fstatSync } from 'node:fs'
import { createDevelopmentChallenge,acceptDevelopment } from '../dist/src/experiment/delegation.js'
import { publicRoot } from '../dist/src/provider/trio.js'

process.umask(0o077)
async function run() {
  const [op,pin,...rest]=process.argv.slice(2)
  if(process.platform!=='linux' || !process.getuid() || process.execArgv.length || process.env.NODE_OPTIONS || rest.length)
    throw new Error()
  if(op==='challenge' && pin===undefined) return createDevelopmentChallenge(publicRoot)
  const stdin=fstatSync(0)
  if(op!=='accept' || !/^[a-f0-9]{64}$/.test(pin) || !stdin.isFIFO() && !stdin.isSocket())throw new Error()
  const chunks=[]
  let count=0
  try {
    for await(const chunk of process.stdin) {
      count+=chunk.length
      if(count>8*1024*1024)throw new Error()
      chunks.push(chunk)
    }
    const input=Buffer.concat(chunks)
    try {return acceptDevelopment(publicRoot,input,pin)}
    finally {input.fill(0)}
  } finally {for(const chunk of chunks)chunk.fill(0)}
}
run().then(summary=>console.log(JSON.stringify(summary)),()=>{
  console.error('Development transfer refused')
  process.exitCode=1
})
