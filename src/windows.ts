import { spawn, ChildProcess } from 'node:child_process'
import { join } from 'node:path'
import { Provider } from './provider'

export class WindowsProvider implements Provider {
  private active?: ChildProcess
  cancel() {
    this.active?.kill()
  }

  async register(ids: string[]) {
    const result = await this.request(1, ids, Buffer.alloc(32))
    if (!result.length || result.length > 1024) throw Error('Invalid credential')
    return result.toString('base64url')
  }

  async evaluate(ids: string[], input: Buffer) {
    const result = await this.request(2, ids, input)
    if (result.length !== 33 || !ids[result[0]]) {
      result.fill(0)
      throw Error('Missing PRF')
    }
    return { id: ids[result[0]], secret: result.subarray(1) }
  }

  private async request(op: number, ids: string[], input: Buffer): Promise<Buffer> {
    if (process.platform !== 'win32' || this.active || ids.length > 32 || input.length !== 32)
      throw Error('Unavailable')
    const parts = [Buffer.of(op), input, Buffer.of(ids.length)]
    for (const id of ids) {
      const data = Buffer.from(id, 'base64url')
      if (!data.length || data.length > 1024 || data.toString('base64url') !== id) throw Error('Invalid ID')
      parts.push(Buffer.of(data.length & 255, data.length >> 8), data)
    }
    const child = (this.active = spawn(join(__dirname, 'webauth.exe'), [], {
      windowsHide: true,
      stdio: ['pipe', 'pipe', 'ignore'],
      timeout: 110000,
    }))
    const output = Buffer.alloc(1024)
    let used = 0,
      failed = false
    try {
      await new Promise<void>((resolve, reject) => {
        const fail = () => {
          failed = true
          child.kill()
        }
        child.on('error', fail)
        child.stdin.on('error', fail)
        child.stdout.on('error', fail)
        child.stdout.on('data', (chunk: Buffer) => {
          if (used + chunk.length > output.length) fail()
          else used += chunk.copy(output, used)
          chunk.fill(0)
        })
        child.once('close', (code) =>
          code === 0 && !failed ? resolve() : reject(Error('Windows verification cancelled or unsupported')),
        )
        child.stdin.end(Buffer.concat(parts))
      })
      return Buffer.from(output.subarray(0, used))
    } finally {
      output.fill(0)
      this.active = undefined
    }
  }
}
