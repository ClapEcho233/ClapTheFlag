// Both routes and any return share a single, fixed contest clock. These
// are opportunities at Pi boundaries, never timers or extra solve time.
export const rotationDuration = 900;
export const solverRotation = Object.freeze({
  seconds:Object.freeze([rotationDuration/3,2*rotationDuration/3] as const),
  windowSec:180, branches:2,
});
const singleSwitch = Object.freeze({...solverRotation,seconds:Object.freeze([solverRotation.seconds[0]] as const)});

export type RotationMode = boolean|'once';
export function rotationFor(mode:true|'once') {
  return mode==='once'?singleSwitch:solverRotation;
}

export type RotationStep = 'start'|'resume';

export function rotationWindow(solveAt:number,at:number,rotation:ReturnType<typeof rotationFor>=solverRotation):RotationStep|undefined {
  const elapsed=at-(solveAt-rotationDuration*1000);
  if(!Number.isSafeInteger(elapsed))return;
  const [first,second]=rotation.seconds;
  if(elapsed>=first*1000 && elapsed<(first+rotation.windowSec)*1000)return 'start';
  if(second!==undefined && elapsed>=second*1000 && elapsed<(second+rotation.windowSec)*1000)return 'resume';
}
