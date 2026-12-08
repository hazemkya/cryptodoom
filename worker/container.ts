import { Container } from "@cloudflare/containers";
import type { Env } from "./types.ts";

/**
 * ProbeContainer runs the statically compiled Go 1.27 multi-protocol probe engine
 * inside a Cloudflare Container (lite, 256 MiB, scale-to-zero after 5 minutes idle).
 * Instances are addressed by name from worker/probe-coordinator.ts.
 */
export class ProbeContainer extends Container<Env> {
  defaultPort = 8080;
  sleepAfter = "5m";
  enableInternet = true;
}
