import { readFileSync } from "node:fs";
import {
  createStreamableHttpServer,
  getStreamableHttpPostBudget,
  runStreamableHttpServer,
  type StreamableHttpOptions,
} from "@lidless-labs/effect-operator-kit/streamable-http";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { CallToolRequestSchema, ReadResourceRequestSchema, type CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { getConfig, type MispConfig } from "./config.js";
import { MispClient, withMispHttpCall } from "./client.js";
import { createMutationPolicy, type MutationPolicy } from "./guards.js";
import { boundHttpToolResult } from "./tool-registry.js";
import { UNTRUSTED_NOTICE } from "./untrusted.js";
import { registerEventTools } from "./tools/events.js";
import { registerEventReportTools } from "./tools/event-reports.js";
import { registerAttributeTools } from "./tools/attributes.js";
import { registerCorrelationTools } from "./tools/correlation.js";
import { registerTagTools } from "./tools/tags.js";
import { registerExportTools } from "./tools/exports.js";
import { registerSightingTools } from "./tools/sightings.js";
import { registerWarninglistTools } from "./tools/warninglists.js";
import { registerObjectTools } from "./tools/objects.js";
import { registerGalaxyTools } from "./tools/galaxies.js";
import { registerFeedTools } from "./tools/feeds.js";
import { registerOrganisationTools } from "./tools/organisations.js";
import { registerServerTools } from "./tools/servers.js";
import { registerResources } from "./resources.js";
import { registerPrompts } from "./prompts.js";

const packageJson = JSON.parse(
  readFileSync(new URL("../package.json", import.meta.url), "utf8"),
) as { version?: string };

const HTTP_POST_TIMEOUT_MS = 55_000;

export interface MispServerDeps {
  config?: MispConfig;
  client?: MispClient;
  /** Which state-changing tools may run. Defaults to MISP_ALLOWED_MUTATIONS (read-only when unset). */
  mutations?: MutationPolicy;
}

export function createMispMcpServer(deps: MispServerDeps = {}): McpServer {
  return buildMispMcpServer(deps);
}

function buildMispMcpServer(deps: MispServerDeps, http = false): McpServer {
  const config = deps.config ?? getConfig();
  const client = deps.client ?? new MispClient(config);
  const mutations = deps.mutations ?? createMutationPolicy();
  const server = new McpServer(
    {
      name: "misp-mcp",
      version: packageJson.version ?? "0.0.0",
      description:
        "MCP server for MISP threat intelligence platform - IOC lookups, event management, correlation discovery, and intelligence enrichment",
    },
    {
      instructions:
        `${UNTRUSTED_NOTICE} ` +
        "Tools that change MISP state run only when the operator has enabled them; a refusal is final for that call.",
    }
  );

  if (http) applyHttpLimits(server);

  registerEventTools(server, client, mutations);
  registerEventReportTools(server, client, mutations);
  registerAttributeTools(server, client, mutations);
  registerCorrelationTools(server, client, mutations);
  registerTagTools(server, client, mutations);
  registerExportTools(server, client, mutations);
  registerSightingTools(server, client, mutations);
  registerWarninglistTools(server, client, mutations);
  registerObjectTools(server, client, mutations);
  registerGalaxyTools(server, client, mutations);
  registerFeedTools(server, client, mutations);
  registerOrganisationTools(server, client, mutations);
  registerServerTools(server, client, mutations);
  registerResources(server, client);
  registerPrompts(server);

  return server;
}

function applyHttpLimits({ server }: McpServer): void {
  const setHandler = server.setRequestHandler.bind(server);
  // Install before the SDK registers its tool and resource dispatchers, so HTTP
  // validation, all upstream work, and the result share the same call context.
  server.setRequestHandler = (schema, handler) => {
    const toolCall = Object.is(schema, CallToolRequestSchema);
    if (!toolCall && !Object.is(schema, ReadResourceRequestSchema)) {
      setHandler(schema, handler);
      return;
    }
    setHandler(schema, (request, extra) => {
      const budget = getStreamableHttpPostBudget();
      if (!budget) throw new Error("MCP HTTP call has no POST budget");
      return withMispHttpCall(budget, extra.signal, async () => {
        const result = await handler(request, extra);
        return toolCall && budget.remainingMs() > 0 && !extra.signal.aborted
          ? boundHttpToolResult(result as CallToolResult)
          : result;
      });
    });
  };
}

interface MispHttpDeps extends Omit<MispServerDeps, "client"> {
  env?: NodeJS.ProcessEnv;
}

function httpOptions(deps: MispHttpDeps): StreamableHttpOptions {
  const config = deps.config ?? getConfig();
  const env = deps.env ?? process.env;
  const token = env.MISP_MCP_HTTP_TOKEN?.trim();
  if (!token) throw new Error("MISP_MCP_HTTP_TOKEN is required in HTTP mode");
  const mutations = deps.mutations ?? createMutationPolicy();

  return {
    name: "misp-mcp",
    envPrefix: "MISP_MCP_HTTP",
    env: { MISP_MCP_HTTP_PORT: env.MISP_MCP_HTTP_PORT },
    host: "127.0.0.1", // content-guard: allow infrastructure/loopback-ipv4
    token,
    distinctFrom: [config.apiKey.trim()],
    postTimeoutMs: Math.min(config.timeout, HTTP_POST_TIMEOUT_MS),
    createServer: () => {
      const client = new MispClient(config);
      return {
        server: buildMispMcpServer({ config, client, mutations }, true),
        dispose: () => client.dispose(),
      };
    },
  };
}

export async function createMispHttpServer(deps: MispHttpDeps = {}) {
  return createStreamableHttpServer(httpOptions(deps));
}

function stripSchemaFromToolList(transport: StdioServerTransport): void {
  const send = transport.send.bind(transport);
  (transport as unknown as { send: typeof transport.send }).send = (message) => {
    const tools = (message as { result?: { tools?: unknown } })?.result?.tools;
    if (Array.isArray(tools)) {
      for (const tool of tools) {
        if (tool?.inputSchema) delete tool.inputSchema.$schema;
        if (tool?.outputSchema) delete tool.outputSchema.$schema;
      }
    }
    return send(message);
  };
}

export async function serveMcp(mode: "stdio" | "http" = "stdio"): Promise<void> {
  if (mode === "http") {
    await runStreamableHttpServer(httpOptions({}));
    return;
  }
  const config = getConfig();
  const server = createMispMcpServer({ config });
  const transport = new StdioServerTransport();
  stripSchemaFromToolList(transport);
  await server.connect(transport);
}
