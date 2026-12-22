import { createServer } from 'node:http';

/** Local container health only: no credentials, business records or public listener. */
export async function openWorkerReadiness(options: {
  isReady: () => boolean;
  checkStorage: () => Promise<unknown>;
  port?: number;
  timeoutMs?: number;
}) {
  const timeoutMs = options.timeoutMs ?? 1500;
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 5000) throw new Error('Invalid readiness timeout.');
  let stopping = false, inFlight: Promise<boolean> | undefined, closing: Promise<void> | undefined;
  const admitted = () => !stopping && options.isReady();
  const probe = () => {
    if (!admitted()) return Promise.resolve(false);
    // A timed-out database read remains one shared operation until it settles.
    // Repeated health checks must not accumulate unbounded database work.
    if (!inFlight) inFlight = Promise.resolve().then(options.checkStorage).then(() => admitted(), () => false).finally(() => { inFlight = undefined; });
    return inFlight;
  };
  const server = createServer((request, response) => {
    response.setHeader('Cache-Control', 'no-store');
    response.setHeader('Content-Type', 'application/json');
    response.setHeader('Connection', 'close');
    if (request.method !== 'GET' || request.url !== '/readyz') { response.writeHead(404).end('{"status":"not_found"}\n'); return; }
    let timer: NodeJS.Timeout | undefined;
    void Promise.race([probe(), new Promise<boolean>(resolve => { timer = setTimeout(() => resolve(false), timeoutMs); })])
      .then(ready => {
        const available = ready && admitted();
        if (!response.destroyed) response.writeHead(available ? 200 : 503).end(available ? '{"status":"ready"}\n' : '{"status":"unavailable"}\n');
      }, () => { if (!response.destroyed) response.writeHead(503).end('{"status":"unavailable"}\n'); })
      .finally(() => { if (timer) clearTimeout(timer); });
  });
  server.requestTimeout = 5000; server.headersTimeout = 5000; server.keepAliveTimeout = 1; server.maxConnections = 8;
  await new Promise<void>((resolve, reject) => {
    const failed = (error: Error) => reject(error);
    server.once('error', failed);
    server.listen(options.port ?? 3001, '127.0.0.1', () => { server.off('error', failed); resolve(); });
  });
  return {
    address: server.address(),
    close: (): Promise<void> => {
      if (closing) return closing;
      stopping = true;
      closing = (async () => {
        const stopped = new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
        server.closeAllConnections();
        await stopped;
        await inFlight;
      })();
      return closing;
    }
  };
}
