import { authenticatedFetch } from "@/api/client"

export type SseMessage = { event: string; data: string }

export class SseHttpError extends Error {
  status: number
  constructor(status: number) {
    super(`SSE request failed (${status})`)
    this.name = "SseHttpError"
    this.status = status
  }
}

export async function consumeAuthenticatedSse(
  url: string,
  signal: AbortSignal,
  onMessage: (message: SseMessage) => void,
  onOpen?: () => void
) {
  const response = await authenticatedFetch(url, {
    signal,
  })
  if (!response.ok || !response.body) throw new SseHttpError(response.status)
  onOpen?.()

  const reader = response.body.getReader()
  const decoder = new TextDecoder()
  const maxFrameSize = 4 * 1024 * 1024
  let line = ""
  let event = "message"
  let data: string[] = []
  let frameSize = 0
  let skipLf = false
  const consumeLine = () => {
    if (!line) {
      if (data.length) onMessage({ event, data: data.join("\n") })
      event = "message"
      data = []
      frameSize = 0
    } else {
      const colon = line.indexOf(":")
      const field = colon < 0 ? line : line.slice(0, colon)
      let value = colon < 0 ? "" : line.slice(colon + 1)
      if (value.startsWith(" ")) value = value.slice(1)
      if (field === "event") event = value || "message"
      if (field === "data") data.push(value)
    }
    line = ""
  }
  try {
    while (!signal.aborted) {
      const { done, value } = await reader.read()
      if (done) break
      for (const char of decoder.decode(value, { stream: true })) {
        if (skipLf) {
          skipLf = false
          if (char === "\n") continue
        }
        if (++frameSize > maxFrameSize) throw new Error("SSE frame exceeds limit")
        if (char === "\r" || char === "\n") {
          consumeLine()
          skipLf = char === "\r"
        } else {
          line += char
        }
      }
    }
  } finally {
    try { await reader.cancel() } catch { /* already closed or aborted */ }
    reader.releaseLock()
  }
}
