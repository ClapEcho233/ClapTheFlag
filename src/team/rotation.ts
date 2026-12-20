// The two routes and the return share a single, fixed contest clock. These
// are opportunities at Pi boundaries, never timers or extra solve time.
export const rotationDuration = 900;
export const solverRotation = Object.freeze({
  seconds:Object.freeze([rotationDuration/3,2*rotationDuration/3] as const),
  windowSec:180, branches:2,
});

export type RotationStep = 'start'|'resume';

export function rotationWindow(solveAt:number,at:number):RotationStep|undefined {
  const elapsed=at-(solveAt-rotationDuration*1000);
  if(!Number.isSafeInteger(elapsed))return;
  const [first,second]=solverRotation.seconds;
  if(elapsed>=first*1000 && elapsed<(first+solverRotation.windowSec)*1000)return 'start';
  if(elapsed>=second*1000 && elapsed<(second+solverRotation.windowSec)*1000)return 'resume';
}
