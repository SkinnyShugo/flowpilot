import '@testing-library/jest-dom/vitest'

// jsdom lacks these; React Flow needs them to mount.
class RO { observe() {} unobserve() {} disconnect() {} }
globalThis.ResizeObserver ??= RO as unknown as typeof ResizeObserver
if (!('DOMMatrixReadOnly' in globalThis)) {
  class M { m22 = 1; constructor() {} }
  ;(globalThis as Record<string, unknown>).DOMMatrixReadOnly = M
}
