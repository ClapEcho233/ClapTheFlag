import { constants, closeSync, fstatSync, openSync, readFileSync, realpathSync } from 'node:fs';
import { join } from 'node:path';

// Access only a single owner-controlled object under the fixed snapshot or mock root.
export function datasetFile(dir:string,name:string,max:number) {
  if(!/^[a-z0-9][a-z0-9._-]*$/i.test(name))throw new Error('Invalid dataset object');
  const path=join(dir,name);
  if(realpathSync(path)!==path)throw new Error('Indirect dataset path');
  const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try {
    const st=fstatSync(fd);
    if (!st.isFile() || st.nlink!==1 || st.size<1 || st.size>max || st.uid!==process.getuid?.() || st.mode & 0o077)
      throw new Error('Untrusted dataset file');
    const bytes=readFileSync(fd);
    if(bytes.length!==st.size)throw new Error('Changed dataset file');
    return bytes;
  }finally{closeSync(fd);}
}
