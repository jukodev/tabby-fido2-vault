import { randomBytes, createCipheriv, createDecipheriv, hkdfSync } from 'node:crypto'

const suite = 'HKDF-SHA256+A256GCM'
export interface Box {
  id: string
  name: string
  created: string
  salt: string
  nonce: string
  ciphertext: string
  tag: string
}
export interface State {
  version: 1
  suite: typeof suite
  vault: string
  keys: Box[]
  recovery?: Box
}

export function valid(ok: unknown): asserts ok {
  if (!ok) throw Error('Invalid or incompatible vault data')
}
export const random = (size = 32) => randomBytes(size).toString('base64url')
export const initial = (): State => ({ version: 1, suite, vault: random(), keys: [] })

export function decode(s: string, size?: number) {
  valid(typeof s === 'string' && s.length > 0 && s.length <= 1366)
  const b = Buffer.from(s, 'base64url')
  valid(b.toString('base64url') === s && (size === undefined ? b.length <= 1024 : b.length === size))
  return b
}
export function validate(state: State) {
  valid(state.version === 1 && state.suite === suite)
  decode(state.vault, 32)
  valid(Array.isArray(state.keys) && state.keys.length && state.keys.length <= 32)
  valid(new Set(state.keys.map((k) => k.id)).size === state.keys.length)
  for (const box of state.keys.concat(state.recovery === undefined ? [] : [state.recovery])) {
    if (box === state.recovery) valid(box.id === '@recovery')
    else decode(box.id)
    valid(typeof box.name === 'string' && box.name.trim() && box.name.length <= 64)
    valid(typeof box.created === 'string' && new Date(box.created).toISOString() === box.created)
    decode(box.salt, 32)
    decode(box.nonce, 12)
    decode(box.ciphertext, 32)
    decode(box.tag, 16)
  }
  return state
}

function context(state: State, box: Box, secret: Buffer) {
  valid(secret.length === 32)
  const aad = Buffer.from(
    JSON.stringify([
      'tabby-fido2-vault',
      state.version,
      state.suite,
      state.vault,
      box.id,
      box.name,
      box.created,
      box.salt,
      box.nonce,
    ]),
  )
  const key = Buffer.from(hkdfSync('sha256', secret, decode(box.salt, 32), aad, 32))
  return { aad, key }
}

export function seal(
  state: State,
  id: string,
  name: string,
  secret: Buffer,
  password: string,
  created = new Date().toISOString(),
): Box {
  const box = { id, name, created, salt: random(), nonce: random(12), ciphertext: '', tag: '' }
  const { aad, key } = context(state, box, secret)
  const plain = decode(password, 32)
  try {
    const cipher = createCipheriv('aes-256-gcm', key, decode(box.nonce, 12))
    cipher.setAAD(aad)
    box.ciphertext = Buffer.concat([cipher.update(plain), cipher.final()]).toString('base64url')
    box.tag = cipher.getAuthTag().toString('base64url')
    return box
  } finally {
    key.fill(0)
    plain.fill(0)
  }
}

export function open(state: State, box: Box, secret: Buffer) {
  const { aad, key } = context(state, box, secret)
  let plain: Buffer | undefined
  try {
    const cipher = createDecipheriv('aes-256-gcm', key, decode(box.nonce, 12))
    cipher.setAAD(aad)
    cipher.setAuthTag(decode(box.tag, 16))
    plain = cipher.update(decode(box.ciphertext, 32))
    cipher.final()
    return plain.toString('base64url')
  } finally {
    plain?.fill(0)
    key.fill(0)
  }
}
