import { previewOffline } from './preview.js';

try {
  const args = process.argv.slice(2);
  if (args.length > 1) throw new Error('请将预览选项作为一个 JSON 对象传入');
  console.log(JSON.stringify(await previewOffline(JSON.parse(args[0] ?? '{}')), null, 2));
} catch (error) {
  console.error(error instanceof SyntaxError ? '预览选项不是有效 JSON' : String(error));
  process.exitCode = 1;
}
