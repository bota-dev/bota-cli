/** Node 22's native fetch can lose its abort signal while a response body is
 * read: with `redirect: 'error'`, a garbage collection may drop the internal
 * link from the signal to the body. The signal then fires, but the pending read
 * never settles and the socket stays open. Node 24 is not affected. Every body
 * read therefore ties its own cancellation to the signal. */
const aborted = Object.getOwnPropertyDescriptor(AbortSignal.prototype, 'aborted')!.get!;
const listen = EventTarget.prototype.addEventListener, unlisten = EventTarget.prototype.removeEventListener;

/** Runs the caller's own reader cancellation when the signal fires. A read
 * cancelled this way ends as `done`, so callers must check the signal after
 * each read. The returned function stops listening and joins that one
 * cancellation, starting it if the signal never fired. */
export function cancelReadOnAbort(signal: AbortSignal, cancelReader: () => Promise<void>): () => Promise<void> {
  let cancelled: Promise<void> | undefined;
  const cancel = () => cancelled ??= cancelReader();
  const onAbort = () => { cancel().catch(() => undefined); };
  listen.call(signal, 'abort', onAbort, { once: true });
  if (aborted.call(signal)) onAbort();
  return () => { unlisten.call(signal, 'abort', onAbort); return cancel(); };
}

/** For callers that hand the response to other code, such as `json()` or the
 * MCP SDK: the returned body fails with the signal's reason when it fires, and
 * cancelling it joins the native cancellation. */
export async function fetchWithAbortableBody(input: Parameters<typeof fetch>[0], init: RequestInit & { signal: AbortSignal }): Promise<Response> {
  const response = await fetch(input, init);
  if (!response.body) return response;
  const { signal } = init, reader = response.body.getReader(), cancelRead = cancelReadOnAbort(signal, () => reader.cancel());
  const body = new ReadableStream<Uint8Array>({
    async pull(controller) {
      const part = await reader.read(); signal.throwIfAborted();
      if (part.done) { await cancelRead(); controller.close(); } else controller.enqueue(part.value);
    },
    cancel: cancelRead,
  }, { highWaterMark: 0 });
  return new Response(body, response);
}
