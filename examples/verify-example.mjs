import fs from 'node:fs';
import { verifyExecutionBlockFinality } from '../src/index.js';

const bundle = JSON.parse(
  fs.readFileSync(new URL('../vectors/upgraded/qms_testnet2_bundle_1724_to_1721.json', import.meta.url), 'utf8'),
);

const result = verifyExecutionBlockFinality(
  bundle,
  '0x17be8ae1c76cf8079d4619eb8abd7ebd24761607eec77879cecf303242fd2da7',
  '1721',
);

console.log(JSON.stringify(result, null, 2));
