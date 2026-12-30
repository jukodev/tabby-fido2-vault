import { test } from 'node:test'
import * as assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { runInNewContext } from 'node:vm'
import * as crypto from 'node:crypto'
import * as path from 'node:path'

const code = readFileSync('native/probe.cjs', 'utf8')
function simulate(statuses: number[]) {
  const process = { argv: ['node', 'probe', '--hardware'], exitCode: 0 }
  const lines: string[] = []
  const log = (line: string) => lines.push(line)
  const buffers: Buffer[] = []
  const spawnSync = () => {
    const stdout = Buffer.from('fake-sensitive-response')
    buffers.push(stdout)
    return { status: statuses.shift(), stdout }
  }
  runInNewContext(code, {
    process,
    Buffer,
    console: { log, error: log },
    __dirname: '.',
    require: (id: string) =>
      ({
        'node:path': path,
        'node:crypto': crypto,
        'node:child_process': { spawnSync },
      })[id],
  })
  assert.equal(process.exitCode, 1)
  assert.ok(buffers.at(-1)!.every((byte) => !byte))
  assert.doesNotMatch(lines.join(' '), /fake-sensitive/)
  return lines.at(-1)!
}

test('probe identifies failed registration check without printing the response', () => {
  assert.match(simulate([0, 13]), /First registration: User verification/)
  assert.match(
    simulate([0, -2146893802]),
    /First registration: Windows status 0x80090016/,
  )
})

test('probe reports missing PRF at the assertion stage', () => {
  assert.match(
    simulate([0, 0, 15]),
    /First PRF assertion: Windows did not return/,
  )
})
