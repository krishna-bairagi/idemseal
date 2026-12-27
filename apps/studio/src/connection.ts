export function takeToken(href = location.href, navigation: Pick<History, "replaceState"> = history) {
  const url = new URL(href);
  const fragment = new URLSearchParams(url.hash.slice(1).replace(/^\?/, ""));
  const token = fragment.get("token") || url.searchParams.get("token") || "";
  if (fragment.has("token") || url.searchParams.has("token")) {
    url.searchParams.delete("token");
    if (fragment.has("token")) {
      fragment.delete("token");
      url.hash = fragment.toString();
    }
    navigation.replaceState(null, "", url.pathname + url.search + url.hash);
  }
  return token;
}

export class Connection {
  private readonly abort = new AbortController();
  private retry?: number;
  constructor(private token: string, private unauthorized: () => void) {}

  get closed() { return this.abort.signal.aborted; }
  close() {
    window.clearTimeout(this.retry);
    this.abort.abort();
    this.token = "";
  }

  private async request(path: string, body?: unknown) {
    const stream = path === "/events";
    const headers = new Headers({ Authorization: "Bearer " + this.token });
    if (stream) headers.set("Accept", "text/event-stream");
    if (body !== undefined) headers.set("Content-Type", "application/json");
    const res = await fetch("/api" + path, {
      method: body === undefined ? "GET" : "POST", headers, cache: "no-store", redirect: "error",
      credentials: "omit", mode: "same-origin", referrerPolicy: "no-referrer",
      signal: stream ? this.abort.signal : AbortSignal.any([this.abort.signal, AbortSignal.timeout(20000)]),
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    if (res.status === 401 || res.status === 403) {
      if (!this.closed) this.unauthorized();
      throw new Error("Authorization failed");
    }
    return res;
  }

  async json<T>(path: string, body?: unknown): Promise<T> {
    const response = await this.request(path, body);
    const data = await response.json() as T & { error?: string; outcome?: unknown };
    // Engine refusals are structured execution outcomes delivered with HTTP 409.
    if (!response.ok && !(response.status === 409 && data.outcome)) {
      throw new Error(data.error || "Studio API returned HTTP " + response.status);
    }
    return data;
  }

  // Fetch streams allow Authorization headers. Refresh from the canonical ledger
  // on every data event, including the initial connection and after reconnecting.
  async listen(onData: () => void, onStatus: (live: boolean) => void, delay = 1000) {
    try {
      const res = await this.request("/events");
      if (!res.ok || !res.body || !res.headers.get("content-type")?.startsWith("text/event-stream")) {
        throw new Error("Event stream unavailable");
      }
      const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
      let pending = "";
      for (;;) {
        const chunk = await reader.read();
        if (chunk.done || this.closed) break;
        pending += chunk.value;
        const frames = pending.split(/\r?\n\r?\n/);
        pending = frames.pop()!;
        if (frames.some(frame => /^data:/m.test(frame))) {
          delay = 1000;
          onStatus(true);
          onData();
        }
      }
    } catch {
      // A disconnected stream can be retried safely. Mutations are never retried.
    } finally {
      if (!this.closed) {
        onStatus(false);
        this.retry = window.setTimeout(() => void this.listen(onData, onStatus, Math.min(30000, delay * 2)), delay);
      }
    }
  }
}
