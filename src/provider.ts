export interface Provider {
  register(exclude: string[]): Promise<string>
  evaluate(ids: string[], input: Buffer): Promise<{ id: string; secret: Buffer }>
  cancel(): void
}
