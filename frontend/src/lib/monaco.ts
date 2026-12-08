// Bundle Monaco locally instead of loading it from a CDN (no third-party script origin, CSP-friendly).
// Only the core editor + Python grammar are included to keep the chunk small.
import * as monaco from 'monaco-editor/editor/editor.api'
import 'monaco-editor/languages/definitions/python/register'
import EditorWorker from 'monaco-editor/editor/editor.worker?worker'
import { loader } from '@monaco-editor/react'

self.MonacoEnvironment = { getWorker: () => new EditorWorker() }
loader.config({ monaco })
