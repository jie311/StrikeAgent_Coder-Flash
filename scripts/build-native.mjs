import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const built = spawnSync(
  'cargo',
  ['build', '--manifest-path', 'rust/backend-rs/Cargo.toml', '--features', 'napi', '--lib'],
  { cwd: root, stdio: 'inherit' }
);
if (built.status !== 0) process.exit(built.status || 1);

const debugDir = path.join(root, 'rust/backend-rs/target/debug');
const candidates = ['libbackend_rs.dylib', 'libbackend_rs.so', 'backend_rs.dll', 'libbackend_rs.dll'];
const source = candidates.map((name) => path.join(debugDir, name)).find((file) => fs.existsSync(file));
if (!source) {
  console.error('未找到 napi 动态库');
  process.exit(1);
}
const destDir = path.join(root, 'backend/native');
fs.mkdirSync(destDir, { recursive: true });
fs.copyFileSync(source, path.join(destDir, 'backend-rs.node'));
console.log('已写入 backend/native/backend-rs.node');
