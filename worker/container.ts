import { DurableObject } from "cloudflare:workers";
import type { Env } from "./types.ts";

const idleMs = 5 * 60_000;

export class ProbeRunner extends DurableObject<Env> {
  private starting?: Promise<Fetcher>;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    const container = ctx.container!;
    if (container.running) {
      // A deployment changes the named image but can leave the old process running.
      ctx.blockConcurrencyWhile(async () => {
        const current = await container.inspect();
        if (current?.image && current.image !== container.images.probe) await container.destroy();
        else if (container.running) await container.setInactivityTimeout(idleMs);
      });
    }
  }

  async fetch(request: Request): Promise<Response> {
    this.starting ??= this.ready().finally(() => { this.starting = undefined; });
    // Only a startup failure is safe to send to the other instance.
    const port = await this.starting.catch(() => null);
    if (!port) return new Response("Startup unavailable", {status: 503});
    return port.fetch(request);
  }

  private async ready(): Promise<Fetcher> {
    const container = this.ctx.container!;
    if (!container.running) {
      container.start({ image: container.images.probe, instance: "lite", enableInternet: true });
    }
    await container.setInactivityTimeout(idleMs);
    const port = container.getTcpPort(8080);
    // Only retry readiness. Replaying a submitted probe could duplicate work.
    const deadline = Date.now() + 15_000;
    do {
      try {
        const health = await port.fetch("http://probe/healthz", { signal: AbortSignal.timeout(1000) });
        await health.body?.cancel();
        if (health.ok) return port;
      } catch {
        // The process may still be binding its port.
      }
      await scheduler.wait(200);
    } while (container.running && Date.now() < deadline);
    throw new Error("Probe container did not become ready.");
  }
}
