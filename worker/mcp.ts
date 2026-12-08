import { McpServer } from "@modelcontextprotocol/server";
import { createMcpHandler } from "agents/mcp/server";
import { z } from "zod";
import { formatReportMarkdown } from "./markdown.ts";
import type { Env, ProbeReport } from "./types.ts";
import { normalizeGuidePath, validatePublicHost, validatePublicSSHTarget } from "./validation.ts";

export interface CheckRunner {
  (opts: { host: string; includeSSH: boolean; refresh: boolean }): Promise<
    | { ok: true; report: ProbeReport; cached: boolean }
    | { ok: false; status: number; detail: string }
  >;
}

export interface SSHCheckRunner {
  (opts: { host: string; port: number; refresh: boolean }): Promise<
    | { ok: true; report: ProbeReport; cached: boolean }
    | { ok: false; status: number; detail: string }
  >;
}

export function buildMcpHandler(
  env: Env,
  origin: string,
  runCheck: CheckRunner,
  runSSHCheck?: SSHCheckRunner,
) {
  return createMcpHandler(
    () => {
      const server = new McpServer({
        name: "cryptodoom",
        version: "1.0.0",
      });

      server.registerTool(
        "check_domain",
        {
          description:
            "Check a public domain's post-quantum cryptography readiness (TLS 1.3 ML-KEM hybrids, classical fallback, TLS 1.0/1.1 & static RSA hygiene, certificate chain & Chrome/Edge 15 March 2027 P-256 CA cutoff, HTTP/3 QUIC, Email MX STARTTLS, OIDC/JWKS, DNSSEC, and optional port-22 SSH KEX).",
          inputSchema: z.object({
            host: z.string().describe("Public DNS hostname to check (for example cloudflare.com)."),
            include_ssh: z
              .boolean()
              .optional()
              .default(false)
              .describe("Opt in to pre-auth SSH key-exchange probing on port 22."),
            refresh: z
              .boolean()
              .optional()
              .default(false)
              .describe("Bypass the shared result cache (5 minutes for reachable hosts, 60 seconds for unreachable ones) and run a fresh probe."),
          }),
        },
        async ({ host, include_ssh, refresh }) => {
          const valid = validatePublicHost(host);
          if (!valid.ok) {
            return {
              isError: true,
              content: [{ type: "text", text: `${valid.title}: ${valid.detail}` }],
            };
          }

          const res = await runCheck({
            host: valid.host,
            includeSSH: Boolean(include_ssh),
            refresh: Boolean(refresh),
          });
          if (!res.ok) {
            return {
              isError: true,
              content: [{ type: "text", text: `Probe error (${res.status}): ${res.detail}` }],
            };
          }

          const md = formatReportMarkdown(res.report);
          return {
            content: [
              { type: "text", text: md },
              { type: "text", text: JSON.stringify(res.report, null, 2) },
            ],
          };
        },
      );

      if (runSSHCheck) {
        server.registerTool(
          "check_ssh",
          {
            description:
              "Check a standalone public SSH host, IP address, or host:port for post-quantum readiness (RFC 10042 mlkem768x25519-sha256 key exchange, classical KEX fallback, host key algorithms, deprecated OpenSSH 10.4-10.5 @openssh.com drafts, and weak SHA-1/DSA algorithms). Supports ports 22, 443, and 1024-65535.",
            inputSchema: z.object({
              target: z
                .string()
                .describe("Public SSH hostname, public IPv4/IPv6, host:port, or ssh:// URL (for example github.com or ssh.example.com:2222)."),
              port: z
                .number()
                .int()
                .optional()
                .describe("Optional SSH port override (22, 443, or 1024-65535). Defaults to 22 or the port embedded in target."),
              refresh: z
                .boolean()
                .optional()
                .default(false)
                .describe("Bypass the shared result cache (5 minutes for reachable hosts, 60 seconds for unreachable ones) and run a fresh SSH handshake."),
            }),
          },
          async ({ target, port, refresh }) => {
            const valid = validatePublicSSHTarget(target, port);
            if (!valid.ok) {
              return {
                isError: true,
                content: [{ type: "text", text: `${valid.title}: ${valid.detail}` }],
              };
            }

            const res = await runSSHCheck({
              host: valid.host,
              port: valid.port,
              refresh: Boolean(refresh),
            });
            if (!res.ok) {
              return {
                isError: true,
                content: [{ type: "text", text: `SSH probe error (${res.status}): ${res.detail}` }],
              };
            }

            const md = formatReportMarkdown(res.report);
            return {
              content: [
                { type: "text", text: md },
                { type: "text", text: JSON.stringify(res.report, null, 2) },
              ],
            };
          },
        );
      }

      server.registerTool(
        "list_guides",
        {
          description: "List available post-quantum cryptography migration guides on cryptodoom.",
          inputSchema: z.object({}),
        },
        async () => {
          const res = await env.ASSETS.fetch(new Request(`${origin}/guides/index.txt`));
          if (!res.ok) {
            return {
              isError: true,
              content: [{ type: "text", text: "Unable to load /guides/index.txt." }],
            };
          }
          return {
            content: [{ type: "text", text: await res.text() }],
          };
        },
      );

      server.registerTool(
        "get_guide",
        {
          description:
            "Fetch cryptodoom's agent instructions (/llms.txt) or a specific post-quantum migration guide (such as /guides/inventory.md, /guides/go-tls-mlkem.md, or /guides/openssl-tls-mlkem.md).",
          inputSchema: z.object({
            path: z
              .string()
              .default("/llms.txt")
              .describe("Guide path or slug, e.g. /llms.txt, inventory, go-tls-mlkem, or openssl-tls-mlkem."),
          }),
        },
        async ({ path }) => {
          const safePath = normalizeGuidePath(path);
          if (!safePath) {
            return {
              isError: true,
              content: [
                {
                  type: "text",
                  text: "Invalid guide path. Use /llms.txt or a guide slug listed by list_guides.",
                },
              ],
            };
          }
          const res = await env.ASSETS.fetch(new Request(`${origin}${safePath}`));
          if (!res.ok) {
            return {
              isError: true,
              content: [
                {
                  type: "text",
                  text: `Guide ${safePath} not found. Call list_guides to see published guides.`,
                },
              ],
            };
          }
          return {
            content: [{ type: "text", text: await res.text() }],
          };
        },
      );

      return server;
    },
    {
      route: "/mcp",
      allowedOriginHostnames: "*",
    },
  );
}
