const { spawnSync } = require('node:child_process')
const { randomBytes } = require('node:crypto')
const { join } = require('node:path')
const salt = randomBytes(32)
const reasons = {
  1: 'Helper request or pipe error',
  2: 'Missing-output self-test failed',
  10: 'Windows did not report USB or NFC transport',
  11: 'Missing or truncated authenticator data',
  12: 'User presence was not confirmed',
  13: 'User verification was not confirmed',
  14: 'Backup-eligible or backed-up credential rejected',
  15: 'Windows did not return a 32-byte PRF result',
  16: 'Windows WebAuthn API version 7 or newer required',
  17: 'Missing or incompatible credential attestation',
  18: 'Missing or invalid credential ID',
  19: 'Missing or incompatible assertion',
  20: 'Returned credential was not requested',
}
function run(stage, op, id) {
  const input = Buffer.concat([
    Buffer.of(op),
    salt,
    id ? Buffer.of(1, id.length & 255, id.length >> 8) : Buffer.of(0),
    id || Buffer.alloc(0),
  ])
  const { status, error, stdout } = spawnSync(
    join(__dirname, '../dist/webauth.exe'),
    [],
    {
      input,
      windowsHide: true,
      timeout: 110000,
      stdio: ['pipe', 'pipe', 'ignore'],
    },
  )
  if (
    status !== 0 ||
    (op === 1 && (!stdout.length || stdout.length > 1024)) ||
    (op === 2 && (stdout.length !== 33 || stdout[0] !== 0))
  ) {
    stdout?.fill(0)
    const reason =
      error?.code ||
      reasons[status] ||
      (status === 0
        ? 'Invalid helper response'
        : status === null
          ? 'Helper terminated'
          : 'Windows status 0x' + (status >>> 0).toString(16).padStart(8, '0'))
    throw Error(stage + ': ' + reason)
  }
  return stdout
}
const outputs = []
try {
  run('Self-test', 0)
  console.log('API and missing-output guard OK')
  if (process.argv.includes('--hardware')) {
    const a = run('First registration', 1)
    outputs.push(run('First PRF assertion', 2, a))
    outputs.push(run('Repeated PRF assertion', 2, a))
    if (!outputs[0].equals(outputs[1]))
      throw Error('Repeated PRF result changed')
    console.log('Repeatability OK')
    const b = run('Second registration', 1)
    if (a.equals(b)) throw Error('Duplicate credential ID')
    outputs.push(run('Second credential PRF assertion', 2, b))
    if (outputs[0].equals(outputs[2]))
      throw Error('Credential separation failed')
    console.log('Credential separation OK')
  }
} catch (error) {
  console.error('WebAuthn probe failed — ' + error.message)
  process.exitCode = 1
} finally {
  for (const output of outputs) output.fill(0)
}
