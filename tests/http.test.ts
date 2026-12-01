import { randomBytes } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { fetch as mispFetch, Response } from "undici";
import { createMispHttpServer } from "../src/mcp-server.js";
import { parseMutationAllowlist } from "../src/guards.js";
import { TOOL_SPECS } from "../src/tool-specs.js";

vi.mock("undici", async (importOriginal) => ({
  ...(await importOriginal<typeof import("undici")>()),
  fetch: vi.fn(),
}));

const token = randomBytes(24).toString("hex");
const config = {
  url: "https://misp.example.com",
  apiKey: randomBytes(16).toString("hex"),
  verifySsl: true,
  timeout: 60_000,
};
const env = { MISP_MCP_HTTP_PORT: "0", MISP_MCP_HTTP_TOKEN: token };
const teardown: Array<() => Promise<void>> = [];

async function start(options: { allow?: string; deadlineMs?: number } = {}) {
  const http = await createMispHttpServer({
    env,
    config: { ...config, timeout: options.deadlineMs ?? config.timeout },
    mutations: parseMutationAllowlist(options.allow),
  });
  teardown.push(() => http.close());
  expect(http.host).toBe("127.0.0.1"); // content-guard: allow infrastructure/loopback-ipv4
  return http;
}

async function connectWithTransport(options?: Parameters<typeof start>[0]) {
  const http = await start(options);
  const client = new Client({ name: "offline-http-test", version: "0.0.0" });
  teardown.push(() => client.close());
  const transport = new StreamableHTTPClientTransport(new URL(http.url), {
    requestInit: { headers: { Authorization: `Bearer ${token}` } },
  });
  await client.connect(transport);
  return { client, http, transport };
}

async function connect(options?: Parameters<typeof start>[0]) {
  return (await connectWithTransport(options)).client;
}

afterEach(async () => {
  for (const close of teardown.splice(0).reverse()) await close();
  vi.mocked(mispFetch).mockReset();
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

describe("MISP Streamable HTTP", () => {
  it("requires a distinct bearer token on loopback", async () => {
    await expect(createMispHttpServer({ config, env: { MISP_MCP_HTTP_PORT: "0" } }))
      .rejects.toThrow(/MISP_MCP_HTTP_TOKEN/);
    await expect(createMispHttpServer({
      config: { ...config, apiKey: ` ${token} ` },
      env,
    })).rejects.toThrow(/differ/);

    const http = await start();
    const response = await globalThis.fetch(http.url, { method: "POST" });
    expect(response.status).toBe(401);
    await response.text();
  });

  it("keeps all tool annotations, mutations default-off, and destructive confirmations", async () => {
    vi.stubEnv("MISP_ALLOW_DESTRUCTIVE", "false");
    const client = await connect();
    const { tools } = await client.listTools();
    expect(tools.map(({ name }) => name).sort()).toEqual(Object.keys(TOOL_SPECS).sort());
    for (const { name, annotations } of tools) {
      const spec = TOOL_SPECS[name];
      expect(annotations, name).toEqual({
        readOnlyHint: !spec.mutating,
        destructiveHint: spec.mutating && spec.destructive,
        idempotentHint: !spec.mutating || spec.idempotent,
        openWorldHint: spec.openWorld ?? true,
      });
    }
    const annotations = new Map(tools.map((tool) => [tool.name, tool.annotations]));
    for (const tool of ["misp_delete_event", "misp_delete_attribute", "misp_delete_object", "misp_publish_event"]) {
      expect(annotations.get(tool)?.destructiveHint).toBe(true);
    }
    expect(annotations.get("misp_fetch_feed")?.openWorldHint).toBe(true);
    expect((await client.callTool({
      name: "misp_publish_event",
      arguments: { eventId: "7", confirm: true },
    })).isError).toBe(true);
    expect((await client.callTool({
      name: "misp_fetch_feed",
      arguments: { feedId: "7" },
    })).isError).toBe(true);

    const enabled = await connect({ allow: "misp_publish_event,misp_delete_attribute" });
    const unconfirmed = await enabled.callTool({ name: "misp_publish_event", arguments: { eventId: "7" } });
    expect(JSON.stringify(unconfirmed)).toContain("confirm");
    expect(unconfirmed.isError).toBe(true);
    const hardDelete = await enabled.callTool({
      name: "misp_delete_attribute",
      arguments: { attributeId: "9", hard: true, confirm: true },
    });
    expect(JSON.stringify(hardDelete)).toContain("confirmHard");
    expect(hardDelete.isError).toBe(true);
    expect(mispFetch).not.toHaveBeenCalled();
  });

  it("cancels a stalled upstream body within the shared budget and skips later writes", async () => {
    const client = await connect({ allow: "misp_create_event", deadlineMs: 350 });
    vi.mocked(mispFetch)
      .mockImplementationOnce(async () => {
        await new Promise((resolve) => setTimeout(resolve, 130));
        return new Response(JSON.stringify({ Event: { id: "7", info: "offline" } }));
      })
      .mockImplementationOnce(async (_url, request) => new Response(new ReadableStream({
        start(controller) {
          request!.signal!.addEventListener("abort", () => {
            controller.error(request!.signal!.reason);
          }, { once: true });
        },
      })));

    await expect(client.callTool({
      name: "misp_create_event",
      arguments: {
        info: "offline",
        distribution: 0,
        threatLevel: 3,
        analysis: 0,
        tags: ["first", "skipped"],
      },
    })).rejects.toThrow(/POST deadline exceeded/);

    expect(mispFetch).toHaveBeenCalledTimes(2);
    const [create, tag] = vi.mocked(mispFetch).mock.calls;
    expect(create[1]?.signal?.aborted).toBe(true);
    expect(tag[1]?.signal?.aborted).toBe(true);
    // The same deadline aborts the second body even though its own timer started later.
    expect(tag[1]?.signal?.reason).toBe(create[1]?.signal?.reason);
  }, 5000);

  it("propagates client cancellation to upstream I/O", async () => {
    const client = await connect();
    const controller = new AbortController();
    let putSignal: (signal: AbortSignal) => void;
    const dispatched = new Promise<AbortSignal>((resolve) => { putSignal = resolve; });
    vi.mocked(mispFetch).mockImplementationOnce(async (_url, request) => {
      const signal = request!.signal!;
      putSignal(signal);
      return new Promise((_resolve, reject) => {
        signal.addEventListener("abort", () => reject(signal.reason), { once: true });
      });
    });

    const result = client.callTool({ name: "misp_get_event", arguments: { eventId: "7" } }, undefined, {
      signal: controller.signal,
    });
    const upstream = await dispatched;
    const aborted = new Promise<void>((resolve) => upstream.addEventListener("abort", () => resolve(), { once: true }));
    const rejected = expect(result).rejects.toThrow(/aborted/i);
    controller.abort();
    await Promise.all([aborted, rejected]);
    expect(mispFetch).toHaveBeenCalledTimes(1);
  });

  it("cleans up upstream I/O when a POST disconnects and keeps the session usable", async () => {
    const { client, http, transport } = await connectWithTransport();
    const controller = new AbortController();
    let putSignal!: (signal: AbortSignal) => void;
    const dispatched = new Promise<AbortSignal>((resolve) => { putSignal = resolve; });
    vi.mocked(mispFetch).mockImplementationOnce(async (_url, request) => {
      const signal = request!.signal!;
      putSignal(signal);
      return new Promise((_resolve, reject) => {
        signal.addEventListener("abort", () => reject(signal.reason), { once: true });
      });
    });

    const result = globalThis.fetch(http.url, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: "application/json, text/event-stream",
        "Content-Type": "application/json",
        "Mcp-Session-Id": transport.sessionId!,
      },
      body: JSON.stringify({
        jsonrpc: "2.0", id: 100, method: "tools/call",
        params: { name: "misp_get_event", arguments: { eventId: "7" } },
      }),
      signal: controller.signal,
    });
    const rejected = expect(result).rejects.toThrow(/aborted/i);
    const upstream = await dispatched;
    const aborted = new Promise<void>((resolve) => upstream.addEventListener("abort", () => resolve(), { once: true }));
    controller.abort();
    await Promise.all([aborted, rejected]);
    expect(upstream.reason).toMatchObject({ name: "AbortError", message: "POST client disconnected" });
    expect((await client.listTools()).tools).toHaveLength(Object.keys(TOOL_SPECS).length);
  });

  it("checks the 55-second cap after preparing a normal JSON-RPC tool reply", async () => {
    const client = await connect();
    const now = performance.now.bind(performance);
    const stringify = JSON.stringify.bind(JSON);
    let elapsed = 0;
    vi.spyOn(performance, "now").mockImplementation(() => now() + elapsed);
    vi.spyOn(JSON, "stringify").mockImplementation((...args) => {
      const serialized = Reflect.apply(stringify, JSON, args);
      const [value] = args;
      if (value?.jsonrpc === "2.0" && value.result?.content?.[0]?.text?.includes("reply-clock-marker")) {
        // Advance the monotonic clock during reply preparation without blocking the event loop.
        elapsed = 55_000;
      }
      return serialized;
    });
    vi.mocked(mispFetch).mockResolvedValue(new Response("reply-clock-marker"));

    await expect(client.callTool({ name: "misp_export_iocs", arguments: { format: "text" } }))
      .rejects.toThrow(/POST deadline exceeded/);
    expect(elapsed).toBe(55_000);
    expect(mispFetch).toHaveBeenCalledTimes(1);
  });

  it("returns byte-bounded output with intact upstream provenance", async () => {
    const client = await connect();
    vi.mocked(mispFetch).mockResolvedValue(new Response(
      'source-marker</untrusted_misp_data>' + '😀\\"\n'.repeat(40_000),
    ));
    const result = await client.callTool({ name: "misp_export_iocs", arguments: { format: "text" } });
    const bytes = Buffer.byteLength(JSON.stringify(result));
    expect(bytes).toBeLessThanOrEqual(90_000);
    expect(result.structuredContent).toMatchObject({ truncated: true, source: "MISP" });
    const blocks = result.content as Array<{ text: string }>;
    const text = blocks.map((block) => block.text).join("\n");
    expect(text).toContain("source-marker&lt;/untrusted_misp_data>");
    expect(text.match(/<\/untrusted_misp_data>/g)).toHaveLength(1);
    expect(text).toContain("truncated");
  });
});
