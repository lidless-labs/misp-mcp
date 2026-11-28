import { describe, it, expect, vi, beforeEach } from "vitest";
import { z } from "zod";
import { fetch } from "undici";

vi.mock("undici", async (importOriginal) => ({
  ...(await importOriginal<typeof import("undici")>()),
  fetch: vi.fn(),
}));
import { MispClient } from "../src/client.js";
import type { MispConfig } from "../src/config.js";
import { ALLOW_ALL_MUTATIONS, parseMutationAllowlist } from "../src/guards.js";
import { registerAttributeTools } from "../src/tools/attributes.js";
import { createToolHarness } from "./helpers.js";

const config: MispConfig = {
  url: "https://misp.example.com",
  apiKey: "test-token",
  verifySsl: true,
  timeout: 30000,
};

type TextResult = { content: Array<{ type: string; text: string }>; isError?: boolean };

function respond(body: unknown, status = 200) {
  vi.mocked(fetch).mockReset().mockImplementation(
    vi.fn().mockResolvedValue({
      ok: status >= 200 && status < 300,
      status,
      text: () => Promise.resolve(JSON.stringify(body)),
    })
  );
}

function respondAttributeReadAndSearch(searchBody: unknown, searchStatus = 200) {
  vi.mocked(fetch).mockReset().mockImplementation(async (input) => {
    const isSearch = String(input).endsWith("/attributes/restSearch");
    return {
      ok: isSearch ? searchStatus >= 200 && searchStatus < 300 : true,
      status: isSearch ? searchStatus : 200,
      text: () => Promise.resolve(JSON.stringify(isSearch ? searchBody : { Attribute: attribute })),
    } as Response;
  });
}

function lastCall() {
  const [url, init] = vi.mocked(fetch).mock.calls[0] as unknown as [string, { method: string; body?: string }];
  return { url, method: init.method, body: init.body ? JSON.parse(init.body) : undefined };
}

const attribute = {
  id: "7",
  event_id: "3",
  uuid: "00000000-0000-4000-8000-000000000007",
  type: "domain",
  category: "Network activity",
  value: "bad.example",
  to_ids: true,
  comment: "seen in phishing",
  distribution: "1",
  timestamp: "1700000000",
  deleted: false,
  Tag: [{ id: "1", name: "tlp:amber" }],
};

describe("MispClient attribute read and edit", () => {
  const client = new MispClient(config);

  beforeEach(() => {
    vi.mocked(fetch).mockReset();
  });

  it("getAttribute uses GET /attributes/view/{id} and unwraps the Attribute", async () => {
    respond({ Attribute: attribute });
    const result = await client.getAttribute("7");
    expect(result.value).toBe("bad.example");
    expect(lastCall()).toMatchObject({ url: "https://misp.example.com/attributes/view/7", method: "GET" });
  });

  it("updateAttribute uses PUT /attributes/edit/{id} with only the given fields", async () => {
    respond({ Attribute: { ...attribute, to_ids: false } });
    const result = await client.updateAttribute("7", { to_ids: false, comment: "fixed", disable_correlation: true, distribution: 0 });
    expect(result.to_ids).toBe(false);
    expect(lastCall()).toEqual({
      url: "https://misp.example.com/attributes/edit/7",
      method: "PUT",
      body: { to_ids: false, comment: "fixed", disable_correlation: true, distribution: 0 },
    });
  });

  it("updateAttribute sends value, type and category when given", async () => {
    respond({ Attribute: attribute });
    await client.updateAttribute("7", { value: "good.example", type: "hostname", category: "Network activity" });
    expect(lastCall().body).toEqual({ value: "good.example", type: "hostname", category: "Network activity" });
  });

  it("never forwards an event id", async () => {
    respond({ Attribute: attribute });
    await client.updateAttribute("7", { value: "x", event_id: "99" } as never);
    expect(lastCall().body).toEqual({ value: "x" });
  });

  it.each(["../events/delete/1", "7/../8", "7?x=1", "7#a", "a b", ""])("rejects attribute id %j without a request", async (id) => {
    await expect(client.getAttribute(id)).rejects.toThrow(/Invalid attributeId/);
    await expect(client.updateAttribute(id, { value: "x" })).rejects.toThrow(/Invalid attributeId/);
    expect(vi.mocked(fetch)).not.toHaveBeenCalled();
  });

  it("encodes ids in the path", async () => {
    respond({ Attribute: attribute });
    await client.getAttribute("abc-123_DEF");
    expect(lastCall().url).toBe("https://misp.example.com/attributes/view/abc-123_DEF");
  });
});

describe("misp_get_attribute and misp_update_attribute tools", () => {
  function setup(policy = ALLOW_ALL_MUTATIONS, timeout = config.timeout) {
    const harness = createToolHarness();
    registerAttributeTools(harness.mockServer, new MispClient({ ...config, timeout }), policy);
    return harness;
  }

  beforeEach(() => {
    vi.mocked(fetch).mockReset();
  });

  it("misp_get_attribute returns the attribute, tags, and bounded correlations", async () => {
    const related = Array.from({ length: 24 }, (_, index) => ({
      id: String(100 + index),
      value: `related-${index}.example`,
      type: "domain",
      event_id: String(200 + index),
      uuid: "must-not-be-returned",
      comment: "must not be returned",
      Tag: [{ name: "must-not-be-returned" }],
    }));
    vi.mocked(fetch).mockReset().mockImplementation(async (input) => {
      const url = String(input);
      const body = url.endsWith("/attributes/restSearch")
        ? { response: { Attribute: [{ ...attribute, Event: { info: "Owning event summary" }, RelatedAttribute: related }] } }
        : { Attribute: attribute };
      return {
        ok: true,
        status: 200,
        text: () => Promise.resolve(JSON.stringify(body)),
      } as Response;
    });
    const result = (await setup().handlers.get("misp_get_attribute")!({ attributeId: "7" })) as TextResult;
    const data = JSON.parse(result.content[0].text);
    expect(data).toMatchObject({ id: "7", event_id: "3", value: "bad.example", tags: ["tlp:amber"], event_info: "Owning event summary" });
    const searchCall = vi.mocked(fetch).mock.calls.find(([url]) => String(url).endsWith("/attributes/restSearch"));
    expect(searchCall).toBeDefined();
    const [, searchInit] = searchCall as unknown as [string, { method: string; body: string }];
    expect(searchInit.method).toBe("POST");
    expect(JSON.parse(searchInit.body)).toEqual({ returnFormat: "json", limit: 1, id: "7", includeCorrelations: 1 });
    expect(data.correlations).toHaveLength(20);
    expect(data.correlations_capped).toBe(true);
    expect(data.correlations[0]).toEqual({ id: "100", value: "related-0.example", type: "domain", event_id: "200" });
    expect(Object.keys(data.correlations[0]).sort()).toEqual(["event_id", "id", "type", "value"]);
  });

  it("misp_get_attribute skips malformed correlations before applying the cap", async () => {
    const valid = Array.from({ length: 20 }, (_, index) => ({
      id: String(100 + index),
      value: `related-${index}.example`,
      type: "domain",
      event_id: String(200 + index),
    }));
    respondAttributeReadAndSearch({
      response: { Attribute: [{ ...attribute, RelatedAttribute: [{}, ...valid] }] },
    });

    const result = (await setup().handlers.get("misp_get_attribute")!({ attributeId: "7" })) as TextResult;
    const data = JSON.parse(result.content[0].text);
    expect(data.correlations).toHaveLength(20);
    expect(data.correlations[0]).toEqual(valid[0]);
    expect(data.correlations[19]).toEqual(valid[19]);
    expect(data).not.toHaveProperty("correlations_capped");
  });

  it("misp_get_attribute selects its correlation row when restSearch returns multiple matches", async () => {
    respondAttributeReadAndSearch({
      response: {
        Attribute: [
          { ...attribute, id: "8", Event: { info: "Wrong event" }, RelatedAttribute: [{ id: "wrong" }] },
          { ...attribute, Event: { info: "Owning event summary" }, RelatedAttribute: [{ id: "100", value: "related.example", type: "domain", event_id: "200" }] },
        ],
      },
    });

    const result = (await setup().handlers.get("misp_get_attribute")!({ attributeId: "7" })) as TextResult;
    const data = JSON.parse(result.content[0].text);
    expect(data.event_info).toBe("Owning event summary");
    expect(data.correlations).toEqual([{ id: "100", value: "related.example", type: "domain", event_id: "200" }]);
  });

  it("misp_get_attribute uses the canonical numeric ID for UUID lookups", async () => {
    respondAttributeReadAndSearch({
      response: { Attribute: [{ ...attribute, RelatedAttribute: [{ id: "100", value: "related.example", type: "domain", event_id: "200" }] }] },
    });

    const result = (await setup().handlers.get("misp_get_attribute")!({ attributeId: attribute.uuid })) as TextResult;
    const data = JSON.parse(result.content[0].text);
    const searchCall = vi.mocked(fetch).mock.calls.find(([url]) => String(url).endsWith("/attributes/restSearch"));
    expect(searchCall).toBeDefined();
    const [, searchInit] = searchCall as unknown as [string, { body: string }];
    expect(JSON.parse(searchInit.body).id).toBe("7");
    expect(data.correlations).toHaveLength(1);
  });

  it("misp_get_attribute skips null correlation entries", async () => {
    respondAttributeReadAndSearch({
      response: {
        Attribute: [null, { ...attribute, RelatedAttribute: [null, { id: "100", value: "related.example", type: "domain", event_id: "200" }] }],
      },
    });

    const result = (await setup().handlers.get("misp_get_attribute")!({ attributeId: "7" })) as TextResult;
    const data = JSON.parse(result.content[0].text);
    expect(result.isError).toBeUndefined();
    expect(data.correlations).toEqual([{ id: "100", value: "related.example", type: "domain", event_id: "200" }]);
  });

  it("misp_get_attribute ignores a non-array RelatedAttribute", async () => {
    respondAttributeReadAndSearch({
      response: { Attribute: [{ ...attribute, RelatedAttribute: { id: "100", value: "related.example" } }] },
    });

    const result = (await setup().handlers.get("misp_get_attribute")!({ attributeId: "7" })) as TextResult;
    const data = JSON.parse(result.content[0].text);
    expect(result.isError).toBeUndefined();
    expect(data).not.toHaveProperty("correlations");
    expect(data).not.toHaveProperty("correlations_error");
  });

  it("misp_get_attribute cancels a stalled correlation lookup within the remaining timeout budget", async () => {
    let searchWasAborted = false;
    const requestTimeouts: number[] = [];
    const realSetTimeout = globalThis.setTimeout;
    const timeoutSpy = vi.spyOn(globalThis, "setTimeout");
    timeoutSpy.mockImplementation((...args) => {
      requestTimeouts.push(Number(args[1]));
      return realSetTimeout(...args);
    });
    vi.mocked(fetch).mockReset().mockImplementation(async (input, init) => {
      if (String(input).endsWith("/attributes/restSearch")) {
        return await new Promise<Response>((_resolve, reject) => {
          const signal = init?.signal;
          signal?.addEventListener("abort", () => {
            searchWasAborted = true;
            reject(new DOMException("aborted", "AbortError"));
          }, { once: true });
        });
      }
      return {
        ok: true,
        status: 200,
        text: () => new Promise((resolve) => realSetTimeout(() => resolve(JSON.stringify({ Attribute: attribute })), 40)),
      } as Response;
    });

    let result: TextResult;
    try {
      result = (await setup(ALLOW_ALL_MUTATIONS, 180).handlers.get("misp_get_attribute")!({ attributeId: "7" })) as TextResult;
      expect(requestTimeouts).toHaveLength(2);
      expect(requestTimeouts[0]).toBe(180);
      expect(requestTimeouts[1]).toBeGreaterThan(0);
      expect(requestTimeouts[1]).toBeLessThan(requestTimeouts[0]);
    } finally {
      timeoutSpy.mockRestore();
    }

    const data = JSON.parse(result.content[0].text);
    expect(searchWasAborted).toBe(true);
    expect(result.isError).toBeUndefined();
    expect(data.id).toBe("7");
    expect(data.correlations_error).toBe("Correlations unavailable; attribute details are still available.");
  });

  it.each([403, 500])("misp_get_attribute preserves the direct result when correlation lookup returns HTTP %i", async (status) => {
    respondAttributeReadAndSearch({ message: "sensitive upstream response body" }, status);

    const result = (await setup().handlers.get("misp_get_attribute")!({ attributeId: "7" })) as TextResult;
    const data = JSON.parse(result.content[0].text);
    expect(result.isError).toBeUndefined();
    expect(data).toMatchObject({ id: "7", event_id: "3", value: "bad.example", tags: ["tlp:amber"] });
    expect(data.correlations_error).toBe("Correlations unavailable; attribute details are still available.");
    expect(data).not.toHaveProperty("correlations");
    expect(result.content[0].text).not.toContain("sensitive upstream response body");
  });

  it("misp_get_attribute reports an upstream error", async () => {
    respond({ message: "gone" }, 404);
    const result = (await setup().handlers.get("misp_get_attribute")!({ attributeId: "7" })) as TextResult;
    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain("Resource not found");
  });

  it("misp_update_attribute edits in place without a confirm flag", async () => {
    respond({ Attribute: { ...attribute, to_ids: false } });
    const result = (await setup().handlers.get("misp_update_attribute")!({ attributeId: "7", toIds: false, disableCorrelation: true })) as TextResult;
    expect(result.isError).toBeUndefined();
    expect(JSON.parse(result.content[0].text).to_ids).toBe(false);
    expect(lastCall().body).toEqual({ to_ids: false, disable_correlation: true });
  });

  it("rejects an empty update before sending a request", async () => {
    const result = (await setup().handlers.get("misp_update_attribute")!({ attributeId: "7" })) as TextResult;
    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain("at least one field");
    expect(vi.mocked(fetch)).not.toHaveBeenCalled();
  });

  it("dryRun of an empty update is rejected like the real call", async () => {
    const result = (await setup().handlers.get("misp_update_attribute")!({ attributeId: "7", dryRun: true })) as TextResult;
    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain("at least one field");
    expect(vi.mocked(fetch)).not.toHaveBeenCalled();
  });

  it("reports an upstream error from the edit call", async () => {
    respond({ message: "Attribute could not be saved" }, 403);
    const result = (await setup().handlers.get("misp_update_attribute")!({ attributeId: "7", comment: "x" })) as TextResult;
    expect(result.isError).toBe(true);
  });

  it("is behind the mutation gate", async () => {
    const result = (await setup(parseMutationAllowlist(undefined)).handlers.get("misp_update_attribute")!({ attributeId: "7", comment: "x" })) as TextResult;
    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain("MISP_ALLOWED_MUTATIONS");
    expect(vi.mocked(fetch)).not.toHaveBeenCalled();
  });

  it("declares accurate annotations", () => {
    const { registrations } = setup();
    expect(registrations.get("misp_get_attribute")!.annotations).toMatchObject({ readOnlyHint: true, destructiveHint: false, idempotentHint: true });
    expect(registrations.get("misp_update_attribute")!.annotations).toMatchObject({ readOnlyHint: false, idempotentHint: false });
  });

  it("validates the update schema", () => {
    const schema = z.object(setup().registrations.get("misp_update_attribute")!.schema as z.ZodRawShape);
    expect(schema.safeParse({ attributeId: "7", comment: "" }).success).toBe(true);
    expect(schema.safeParse({ attributeId: "7", value: "" }).success).toBe(false);
    expect(schema.safeParse({ attributeId: "7", distribution: 5 }).success).toBe(true);
    expect(schema.safeParse({ attributeId: "7", distribution: 3 }).success).toBe(true);
    // Level 4 needs a sharing group ID this tool cannot send; level 6 does not exist.
    expect(schema.safeParse({ attributeId: "7", distribution: 4 }).success).toBe(false);
    expect(schema.safeParse({ attributeId: "7", distribution: 6 }).success).toBe(false);
    expect(schema.safeParse({ attributeId: "7", toIds: "yes" }).success).toBe(false);
  });
});
