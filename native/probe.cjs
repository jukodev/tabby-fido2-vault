const { spawnSync } = require('node:child_process')
const { randomBytes } = require('node:crypto')
const salt = randomBytes(32)
function run(op, id) {
  const input = Buffer.concat([
    Buffer.of(op),
    salt,
    id ? Buffer.of(1, id.length & 255, id.length >> 8) : Buffer.of(0),
    id || Buffer.alloc(0),
  ])
  const result = spawnSync('./dist/webauth.exe', [], { input, windowsHide: true })
  if (result.status !== 0 || (op === 2 && result.stdout.length !== 33)) throw Error('WebAuthn probe failed')
  return result.stdout
}
run(0)
console.log('API and missing-output guard OK')
if (process.argv.includes('--hardware')) {
  const a = run(1)
  const x = run(2, a),
    y = run(2, a),
    z = run(2, run(1))
  const ok = x.equals(y) && !x.equals(z)
  for (const b of [x, y, z]) b.fill(0)
  if (!ok) throw Error('PRF mismatch')
  console.log('Repeatability and separation OK')
}
