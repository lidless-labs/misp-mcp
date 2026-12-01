// Use undici's own fetch, not the Node.js global fetch. The global fetch is
// backed by the undici copy bundled into the Node runtime, and passing it a
// dispatcher from the npm undici package fails whenever the two versions
// disagree on the dispatcher interface (e.g. Node 22 + undici 8 rejects every
// request with "invalid onRequestStart method" before anything hits the wire).
import { AsyncLocalStorage } from "node:async_hooks";
import type { StreamableHttpPostBudget } from "@lidless-labs/effect-operator-kit/streamable-http";
import { Agent, fetch, type Response } from "undici";
import { MISP_MAX_RESPONSE_BYTES_DEFAULT, type MispConfig } from "./config.js";
import { sanitizeErrorMessage } from "./safe-error.js";
import type {
  MispEvent,
  MispAttribute,
  MispObject,
  MispSighting,
  MispEventReport,
  MispObjectTemplate,
  MispFeed,
  MispOrganisation,
  MispGalaxyCluster,
  MispSharingGroup,
  MispServerVersion,
  EventSearchResponse,
  AttributeSearchResponse,
  EventResponse,
  DescribeTypesResponse,
  TagListResponse,
  WarninglistCheckResponse,
  StatisticsResponse,
} from "./types.js";

// Allow numeric IDs or UUIDs (and any combination of [A-Za-z0-9_-]). Reject
// anything that could alter the URL path (slashes, query/fragment chars, etc).
export const ID_PATTERN = /^[A-Za-z0-9_-]+$/;
function encodeId(id: string, kind = "id"): string {
  if (!ID_PATTERN.test(id)) {
    throw new Error(`Invalid ${kind}: ${JSON.stringify(id)}`);
  }
  return encodeURIComponent(id);
}

// fetch wraps network failures in a generic "fetch failed" error and buries
// the real reason (DNS, refused connection, TLS rejection, ...) in the cause
// chain. Unwrap it so users can diagnose connectivity instead of guessing.
function describeFetchError(err: unknown): string {
  const parts: string[] = [];
  const codes: string[] = [];
  let current: unknown = err;
  while (current instanceof Error) {
    parts.push(current.message);
    const code = (current as NodeJS.ErrnoException).code;
    if (code) codes.push(code);
    current = current.cause;
  }
  if (parts.length === 0) parts.push(String(err));

  const detail = [...new Set(parts)].join(" -> ");
  const allCodes = codes.join(",");
  const lowerDetail = detail.toLowerCase();

  if (
    /CERT|SELF_SIGNED|UNABLE_TO_VERIFY|DEPTH_ZERO/.test(allCodes) ||
    lowerDetail.includes("certificate")
  ) {
    return `${detail} (TLS certificate rejected; set MISP_VERIFY_SSL=false if your MISP instance uses a self-signed certificate)`;
  }
  if (/ENOTFOUND|EAI_AGAIN/.test(allCodes)) {
    return `${detail} (could not resolve the MISP_URL hostname from this machine)`;
  }
  if (/ECONNREFUSED|EHOSTUNREACH|ENETUNREACH|ETIMEDOUT|ECONNRESET/.test(allCodes)) {
    return `${detail} (MISP_URL is not reachable from this machine; check the URL, port, and any firewall or proxy in between)`;
  }
  return detail;
}

const MAX_ERROR_DETAIL_CHARS = 200;

interface CreationTagResults {
  applied: string[];
  failed: Array<{ tag: string; error: string; outcome: "unverified" }>;
  skipped: string[];
  skipped_reason?: string;
  refresh_warning?: string;
}

type CreationResult<T> = T & { tag_results?: CreationTagResults };

function statusClass(status: number): string {
  if (status >= 500) return "server error";
  if (status >= 400) return "client error";
  return "unexpected status";
}

class ResponseTooLargeError extends Error {
  constructor(limit: number) {
    super(`MISP API response exceeded the ${limit} byte limit (see MISP_MAX_RESPONSE_BYTES)`);
    this.name = "ResponseTooLargeError";
  }
}

const callContext = new AsyncLocalStorage<{
  budget: StreamableHttpPostBudget;
  signal: AbortSignal;
}>();

/** Propagate the transport budget and SDK lifecycle signal through the MISP client. */
export function withMispHttpCall<T>(budget: StreamableHttpPostBudget, sdkSignal: AbortSignal, run: () => T): T {
  return callContext.run({
    budget,
    signal: AbortSignal.any([budget.signal, sdkSignal]),
  }, run);
}

function checkCallBudget(call: ReturnType<typeof callContext.getStore>): void {
  if (!call) return;
  const remaining = call.budget.remainingMs();
  if (call.signal.reason?.name === "TimeoutError" || (remaining === 0 && !call.signal.aborted)) {
    throw new Error("MCP HTTP call deadline exceeded. Check MISP before retrying a write.");
  }
  if (call.signal.aborted) throw new Error("MCP HTTP call cancelled. Check MISP before retrying a write.");
}

export class MispClient {
  private baseUrl: string;
  private apiKey: string;
  private timeout: number;
  private maxResponseBytes: number;
  private dispatcher: Agent;

  constructor(config: MispConfig) {
    this.baseUrl = config.url;
    this.apiKey = config.apiKey;
    this.timeout = config.timeout;
    this.maxResponseBytes = config.maxResponseBytes ?? MISP_MAX_RESPONSE_BYTES_DEFAULT;
    this.dispatcher = new Agent({
      connect: { rejectUnauthorized: config.verifySsl },
    });
  }

  get requestTimeoutMs(): number {
    return this.timeout;
  }

  async dispose(): Promise<void> {
    await this.dispatcher.destroy();
  }

  private async request<T>(
    method: string,
    path: string,
    body?: unknown,
    rawResponse?: false,
    timeoutMs?: number
  ): Promise<T>;
  private async request(
    method: string,
    path: string,
    body: unknown,
    rawResponse: true,
    timeoutMs?: number
  ): Promise<string>;
  private async request<T>(
    method: string,
    path: string,
    body?: unknown,
    rawResponse = false,
    timeoutMs = this.timeout
  ): Promise<T | string> {
    const call = callContext.getStore();
    checkCallBudget(call);
    const url = `${this.baseUrl}${path}`;

    const headers: Record<string, string> = {
      Authorization: this.apiKey,
      Accept: "application/json",
      "Content-Type": "application/json",
    };

    const controller = new AbortController();
    const signal = call
      ? AbortSignal.any([call.signal, controller.signal])
      : controller.signal;
    let timedOut = false;
    const timeoutId = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, timeoutMs);

    // The timer stays armed until the body has been read, so a server that
    // sends headers and then stalls cannot hang the caller.
    try {
      let response: Response;
      try {
        const requestBody = body ? JSON.stringify(body) : undefined;
        checkCallBudget(call);
        response = await fetch(url, {
          method,
          headers,
          body: requestBody,
          signal,
          dispatcher: this.dispatcher,
        });
      } catch (err) {
        checkCallBudget(call);
        throw this.requestFailure(err, timedOut);
      }

      let text: string;
      try {
        text = await this.readBody(response, controller);
      } catch (err) {
        checkCallBudget(call);
        if (err instanceof ResponseTooLargeError) throw err;
        throw this.requestFailure(err, timedOut);
      }
      checkCallBudget(call);

      if (!response.ok) {
        const statusMessages: Record<number, string> = {
          401: "Invalid API key or unauthorized",
          403: "Insufficient permissions",
          404: "Resource not found",
          405: "Method not allowed",
        };

        const prefix =
          statusMessages[response.status] ||
          `HTTP ${response.status} (${statusClass(response.status)})`;
        const detail = response.status < 500 ? this.extractErrorDetail(text) : "";
        throw new Error(detail ? `${prefix}: ${detail}` : prefix);
      }

      if (rawResponse) {
        return text;
      }

      try {
        return JSON.parse(text) as T;
      } catch {
        throw new Error("Failed to parse MISP response as JSON");
      }
    } finally {
      clearTimeout(timeoutId);
    }
  }

  private requestFailure(err: unknown, timedOut: boolean): Error {
    if (timedOut || (err instanceof Error && err.name === "AbortError")) {
      return new Error(`MISP API timeout after ${this.timeout}ms`);
    }
    return new Error(this.redact(`MISP API request failed: ${describeFetchError(err)}`));
  }

  /**
   * Reads the response body into memory, enforcing the byte cap while
   * streaming. Responses without a body stream (empty bodies) fall back to
   * text().
   */
  private async readBody(response: Response, controller: AbortController): Promise<string> {
    const limit = this.maxResponseBytes;
    const tooLarge = () => {
      controller.abort();
      return new ResponseTooLargeError(limit);
    };

    const declared = Number(response.headers?.get("content-length"));
    if (Number.isFinite(declared) && declared > limit) {
      throw tooLarge();
    }

    if (!response.body) {
      const text = await response.text();
      if (Buffer.byteLength(text) > limit) throw tooLarge();
      return text;
    }

    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > limit) {
        await reader.cancel().catch(() => undefined);
        throw tooLarge();
      }
      chunks.push(value);
    }
    return Buffer.concat(chunks).toString("utf8");
  }

  /**
   * Extracts a short, redacted message from a 4xx JSON error body. Raw bodies
   * are never returned: anything that is not a plain `message`/`errors` field
   * is dropped, control characters are removed, and the result is capped.
   */
  private extractErrorDetail(text: string): string {
    let candidate: unknown;
    try {
      const parsed = JSON.parse(text) as { message?: unknown; errors?: unknown };
      candidate = parsed?.message ?? parsed?.errors;
    } catch {
      return "";
    }
    if (candidate === undefined || candidate === null) return "";

    const raw = typeof candidate === "string" ? candidate : JSON.stringify(candidate);
    const cleaned = this.redact(raw).replace(/[\u0000-\u001f\u007f]+/g, " ").trim();
    return cleaned.slice(0, MAX_ERROR_DETAIL_CHARS);
  }

  /** Removes the API key and credential-shaped text, and caps the length. */
  redact(text: string): string {
    return sanitizeErrorMessage(text, [this.apiKey]);
  }

  // --- Event methods ---

  async searchEvents(params: {
    value?: string;
    type?: string;
    category?: string;
    tags?: string[];
    eventid?: string;
    org?: string;
    dateFrom?: string;
    dateTo?: string;
    last?: string;
    published?: boolean;
    limit?: number;
    page?: number;
  }): Promise<MispEvent[]> {
    const body: Record<string, unknown> = {
      returnFormat: "json",
      limit: params.limit ?? 50,
    };

    if (params.value) body.value = params.value;
    if (params.type) body.type = params.type;
    if (params.category) body.category = params.category;
    if (params.tags) body.tags = params.tags;
    if (params.eventid) body.eventid = params.eventid;
    if (params.org) body.org = params.org;
    if (params.dateFrom) body.from = params.dateFrom;
    if (params.dateTo) body.to = params.dateTo;
    if (params.last) body.last = params.last;
    if (params.published !== undefined) body.published = params.published ? 1 : 0;
    if (params.page) body.page = params.page;

    const data = await this.request<EventSearchResponse>(
      "POST",
      "/events/restSearch",
      body
    );
    return (data.response || []).map((r) => r.Event);
  }

  async getEvent(eventId: string): Promise<MispEvent> {
    const data = await this.request<EventResponse>(
      "GET",
      `/events/view/${encodeId(eventId, "eventId")}`
    );
    return data.Event;
  }

  async createEvent(params: {
    info: string;
    distribution: number;
    threat_level_id: number;
    analysis: number;
    date?: string;
    tags?: string[];
  }): Promise<CreationResult<MispEvent>> {
    const eventData: Record<string, unknown> = {
      info: params.info,
      distribution: params.distribution,
      threat_level_id: params.threat_level_id,
      analysis: params.analysis,
    };

    if (params.date) eventData.date = params.date;

    const data = await this.request<EventResponse>("POST", "/events/add", {
      Event: eventData,
    });

    const event = data.Event;
    if (!params.tags?.length) return event;

    const tagResults = await this.applyCreationTags(event.id, params.tags, (id, tag) => this.tagEvent(id, tag));
    if (tagResults.failed.length || tagResults.skipped.length) return { ...event, tag_results: tagResults };

    try {
      const refreshed = await this.getEvent(event.id);
      if (!refreshed?.id || String(refreshed.id) !== String(event.id)) {
        throw new Error("MISP did not return the created event");
      }
      return refreshed;
    } catch (err) {
      return {
        ...event,
        tag_results: {
          ...tagResults,
          refresh_warning: `Could not refresh the created event: ${this.redact(err instanceof Error ? err.message : String(err))}`,
        },
      };
    }
  }

  async updateEvent(
    eventId: string,
    params: {
      info?: string;
      threat_level_id?: number;
      analysis?: number;
    }
  ): Promise<MispEvent> {
    const eventData: Record<string, unknown> = {};
    if (params.info !== undefined) eventData.info = params.info;
    if (params.threat_level_id !== undefined)
      eventData.threat_level_id = params.threat_level_id;
    if (params.analysis !== undefined) eventData.analysis = params.analysis;

    const data = await this.request<EventResponse>(
      "POST",
      `/events/edit/${encodeId(eventId, "eventId")}`,
      { Event: eventData }
    );
    return data.Event;
  }

  async publishEvent(eventId: string): Promise<{ message: string }> {
    return this.request<{ message: string }>(
      "POST",
      `/events/publish/${encodeId(eventId, "eventId")}`
    );
  }

  async tagEvent(eventId: string, tag: string): Promise<unknown> {
    return this.request("POST", "/events/addTag", {
      event: eventId,
      tag,
    });
  }

  async untagEvent(eventId: string, tag: string): Promise<unknown> {
    return this.request("POST", "/events/removeTag", {
      event: eventId,
      tag,
    });
  }

  // --- Attribute methods ---

  async searchAttributes(params: {
    id?: string;
    value?: string;
    type?: string;
    category?: string;
    tags?: string[];
    to_ids?: boolean;
    includeCorrelations?: boolean;
    last?: string;
    limit?: number;
    page?: number;
    timeoutMs?: number;
  }): Promise<MispAttribute[]> {
    const body: Record<string, unknown> = {
      returnFormat: "json",
      limit: params.limit ?? 50,
    };

    if (params.id) body.id = params.id;
    if (params.value) body.value = params.value;
    if (params.type) body.type = params.type;
    if (params.category) body.category = params.category;
    if (params.tags) body.tags = params.tags;
    if (params.to_ids !== undefined) body.to_ids = params.to_ids ? 1 : 0;
    if (params.includeCorrelations)
      body.includeCorrelations = 1;
    if (params.last) body.last = params.last;
    if (params.page) body.page = params.page;

    const data = await this.request<AttributeSearchResponse>(
      "POST",
      "/attributes/restSearch",
      body,
      false,
      params.timeoutMs
    );
    return data.response?.Attribute || [];
  }

  async addAttribute(
    eventId: string,
    params: {
      type: string;
      value: string;
      category?: string;
      to_ids?: boolean;
      comment?: string;
      distribution?: number;
      tags?: string[];
    }
  ): Promise<CreationResult<MispAttribute>> {
    const attrData: Record<string, unknown> = {
      type: params.type,
      value: params.value,
    };

    if (params.category) attrData.category = params.category;
    if (params.to_ids !== undefined) attrData.to_ids = params.to_ids;
    if (params.comment) attrData.comment = params.comment;
    if (params.distribution !== undefined)
      attrData.distribution = params.distribution;

    const data = await this.request<{ Attribute: MispAttribute }>(
      "POST",
      `/attributes/add/${encodeId(eventId, "eventId")}`,
      attrData
    );

    const attribute = data.Attribute;
    if (!params.tags?.length || !attribute) return attribute;

    const tagResults = await this.applyCreationTags(attribute.id, params.tags, (id, tag) =>
      this.request("POST", "/attributes/addTag", { attribute: id, tag })
    );
    return tagResults.failed.length || tagResults.skipped.length
      ? { ...attribute, tag_results: tagResults }
      : attribute;
  }

  private async applyCreationTags(
    id: string | undefined,
    tags: string[],
    apply: (id: string, tag: string) => Promise<unknown>
  ): Promise<CreationTagResults> {
    const uniqueTags = [...new Set(tags)];
    if (!id) {
      return {
        applied: [],
        failed: [],
        skipped: uniqueTags,
        skipped_reason: "MISP did not return an ID for the created record.",
      };
    }

    const applied: string[] = [];
    for (const tag of uniqueTags) {
      try {
        await apply(id, tag);
        applied.push(tag);
      } catch (err) {
        return {
          applied,
          failed: [{
            tag,
            error: this.redact(err instanceof Error ? err.message : String(err)),
            outcome: "unverified",
          }],
          skipped: uniqueTags.slice(applied.length + 1),
        };
      }
    }

    return { applied, failed: [], skipped: [] };
  }

  async getAttribute(attributeId: string): Promise<MispAttribute> {
    const data = await this.request<{ Attribute: MispAttribute }>(
      "GET",
      `/attributes/view/${encodeId(attributeId, "attributeId")}`
    );
    return data.Attribute;
  }

  /** Edits an attribute in place. The owning event cannot be changed. */
  async updateAttribute(
    attributeId: string,
    params: {
      value?: string;
      type?: string;
      category?: string;
      to_ids?: boolean;
      comment?: string;
      disable_correlation?: boolean;
      distribution?: number;
    }
  ): Promise<MispAttribute> {
    const attrData: Record<string, unknown> = {};
    if (params.value !== undefined) attrData.value = params.value;
    if (params.type !== undefined) attrData.type = params.type;
    if (params.category !== undefined) attrData.category = params.category;
    if (params.to_ids !== undefined) attrData.to_ids = params.to_ids;
    if (params.comment !== undefined) attrData.comment = params.comment;
    if (params.disable_correlation !== undefined)
      attrData.disable_correlation = params.disable_correlation;
    if (params.distribution !== undefined) attrData.distribution = params.distribution;

    const data = await this.request<{ Attribute: MispAttribute }>(
      "PUT",
      `/attributes/edit/${encodeId(attributeId, "attributeId")}`,
      attrData
    );
    return data.Attribute;
  }

  async deleteAttribute(
    attributeId: string,
    hard = false
  ): Promise<{ message: string }> {
    const body = hard ? { hard: 1 } : {};
    return this.request<{ message: string }>(
      "POST",
      `/attributes/delete/${encodeId(attributeId, "attributeId")}`,
      body
    );
  }

  // --- Describe types ---

  async describeTypes(): Promise<DescribeTypesResponse["result"]> {
    const data = await this.request<DescribeTypesResponse>(
      "GET",
      "/attributes/describeTypes"
    );
    return data.result;
  }

  // --- Tags ---

  async listTags(search?: string): Promise<MispTag[]> {
    const path = search
      ? `/tags/search/${encodeURIComponent(search)}`
      : "/tags";
    const data = await this.request<TagListResponse>("GET", path);
    return data.Tag || [];
  }

  // --- Sightings ---

  async addSighting(params: {
    attributeId?: string;
    value?: string;
    type: number;
    source?: string;
    timestamp?: string;
  }): Promise<MispSighting> {
    const body: Record<string, unknown> = {
      type: params.type,
    };

    if (params.value) body.value = params.value;
    if (params.source) body.source = params.source;
    if (params.timestamp) body.timestamp = params.timestamp;

    const path = params.attributeId
      ? `/sightings/add/${encodeId(params.attributeId, "attributeId")}`
      : "/sightings/add";

    const data = await this.request<{ Sighting: MispSighting }>("POST", path, body);
    return data.Sighting;
  }

  /** Lists every sighting recorded on an event. The endpoint is not paginated. */
  async listSightings(eventId: string): Promise<MispSighting[]> {
    // MISP compares this route value with numeric event IDs only: a UUID matches
    // nothing and a zero means "no event filter", which returns sightings from
    // every event the caller can see. Require a positive numeric ID.
    if (!/^[1-9]\d*$/.test(eventId)) {
      throw new Error(`Invalid eventId: ${JSON.stringify(eventId)}; a numeric event ID is required`);
    }
    const data = await this.request<Array<{ Sighting?: MispSighting } & Partial<MispSighting>>>(
      "GET",
      `/sightings/index/${encodeId(eventId, "eventId")}`
    );
    return (Array.isArray(data) ? data : []).map((s) => (s.Sighting ?? s) as MispSighting);
  }

  // --- Event reports ---

  /**
   * Lists event reports for one event. The event filter is sent to MISP as a
   * named path parameter so a large instance does not return every report; the
   * result is still filtered here in case the server ignores the parameter.
   */
  async listEventReports(eventId: string): Promise<MispEventReport[]> {
    // The event_id filter is compared with numeric event IDs only, so a UUID
    // would silently match nothing.
    if (!/^[1-9]\d*$/.test(eventId)) {
      throw new Error(`Invalid eventId: ${JSON.stringify(eventId)}; a numeric event ID is required`);
    }
    const data = await this.request<Array<{ EventReport?: MispEventReport } & Partial<MispEventReport>>>(
      "GET",
      `/eventReports/index/event_id:${encodeId(eventId, "eventId")}`
    );
    return (Array.isArray(data) ? data : [])
      .map((r) => (r.EventReport ?? r) as MispEventReport)
      .filter((r) => String(r.event_id) === eventId);
  }

  async getEventReport(eventReportId: string): Promise<MispEventReport> {
    const data = await this.request<{ EventReport: MispEventReport }>(
      "GET",
      `/eventReports/view/${encodeId(eventReportId, "eventReportId")}`
    );
    return data.EventReport;
  }

  async addEventReport(
    eventId: string,
    params: { name: string; content: string; distribution?: number }
  ): Promise<MispEventReport> {
    const body: Record<string, unknown> = {
      name: params.name,
      content: params.content,
    };
    if (params.distribution !== undefined) body.distribution = params.distribution;

    const data = await this.request<{ EventReport: MispEventReport }>(
      "POST",
      `/eventReports/add/${encodeId(eventId, "eventId")}`,
      body
    );
    return data.EventReport;
  }

  // --- Warninglists ---

  async checkWarninglists(value: string): Promise<WarninglistCheckResponse> {
    return this.request<WarninglistCheckResponse>(
      "POST",
      "/warninglists/checkValue",
      [value]
    );
  }

  // --- Statistics ---

  async getStatistics(): Promise<StatisticsResponse> {
    return this.request<StatisticsResponse>("GET", "/events/index");
  }

  // --- Taxonomies ---

  async listTaxonomies(): Promise<
    Array<{ namespace: string; description: string; version: string; enabled: boolean }>
  > {
    const data = await this.request<
      Array<{ Taxonomy: { namespace: string; description: string; version: string; enabled: boolean } }>
    >("GET", "/taxonomies");
    return (data || []).map((t) => t.Taxonomy);
  }

  // --- Exports ---

  async exportEvents(params: {
    eventId?: string;
    format: string;
    type?: string;
    tags?: string[];
    last?: string;
  }): Promise<string> {
    const formatEndpoints: Record<string, string> = {
      csv: "/events/csv/download",
      stix: "/events/stix/download",
      suricata: "/events/nids/suricata/download",
      snort: "/events/nids/snort/download",
      text: "/attributes/text/download",
      rpz: "/attributes/rpz/download",
    };

    const endpoint = formatEndpoints[params.format];
    if (!endpoint) {
      throw new Error(
        `Unsupported export format: ${params.format}. Supported: ${Object.keys(formatEndpoints).join(", ")}`
      );
    }

    const body: Record<string, unknown> = {};
    if (params.eventId) body.eventid = params.eventId;
    if (params.type) body.type = params.type;
    if (params.tags) body.tags = params.tags;
    if (params.last) body.last = params.last;

    return this.request("POST", endpoint, body, true);
  }

  async exportHashes(params: {
    format: string;
    last?: string;
    tags?: string[];
  }): Promise<string> {
    const validFormats = ["md5", "sha1", "sha256"];
    if (!validFormats.includes(params.format)) {
      throw new Error(
        `Unsupported hash format: ${params.format}. Supported: ${validFormats.join(", ")}`
      );
    }

    let path = `/events/hids/${params.format}/download`;
    const queryParts: string[] = [];
    if (params.last) queryParts.push(`last=${encodeURIComponent(params.last)}`);
    if (params.tags) queryParts.push(`tags=${encodeURIComponent(params.tags.join(","))}`);
    if (queryParts.length > 0) path += `?${queryParts.join("&")}`;

    return this.request("GET", path, undefined, true);
  }

  // --- Objects ---

  async listObjectTemplates(): Promise<MispObjectTemplate[]> {
    const data = await this.request<
      Array<{ ObjectTemplate: MispObjectTemplate }>
    >("GET", "/objectTemplates");
    return (data || []).map((t) => t.ObjectTemplate);
  }

  async getObjectTemplate(templateId: string): Promise<MispObjectTemplate> {
    const data = await this.request<{ ObjectTemplate: MispObjectTemplate }>(
      "GET",
      `/objectTemplates/view/${encodeId(templateId, "templateId")}`
    );
    return data.ObjectTemplate;
  }

  async addObject(
    eventId: string,
    params: {
      name: string;
      attributes: Array<{
        object_relation: string;
        type: string;
        value: string;
        to_ids?: boolean;
        comment?: string;
      }>;
      comment?: string;
      distribution?: number;
    }
  ): Promise<MispObject> {
    const body: Record<string, unknown> = {
      name: params.name,
      Attribute: params.attributes.map((a) => ({
        object_relation: a.object_relation,
        type: a.type,
        value: a.value,
        to_ids: a.to_ids ?? false,
        comment: a.comment,
      })),
    };

    if (params.comment) body.comment = params.comment;
    if (params.distribution !== undefined)
      body.distribution = params.distribution;

    const data = await this.request<{ Object: MispObject }>(
      "POST",
      `/objects/add/${encodeId(eventId, "eventId")}`,
      body
    );
    return data.Object;
  }

  async deleteObject(
    objectId: string,
    hard = false
  ): Promise<{ message: string }> {
    const body = hard ? { hard: 1 } : {};
    return this.request<{ message: string }>(
      "POST",
      `/objects/delete/${encodeId(objectId, "objectId")}`,
      body
    );
  }

  // --- Galaxies ---

  async listGalaxies(): Promise<
    Array<{ id: string; name: string; type: string; description: string; uuid: string }>
  > {
    const data = await this.request<
      Array<{ Galaxy: { id: string; name: string; type: string; description: string; uuid: string } }>
    >("GET", "/galaxies");
    return (data || []).map((g) => g.Galaxy);
  }

  async getGalaxy(galaxyId: string): Promise<{
    id: string;
    uuid: string;
    name: string;
    type: string;
    description: string;
    GalaxyCluster?: MispGalaxyCluster[];
  }> {
    const data = await this.request<{
      Galaxy: { id: string; uuid: string; name: string; type: string; description: string };
      GalaxyCluster?: MispGalaxyCluster[];
    }>("GET", `/galaxies/view/${encodeId(galaxyId, "galaxyId")}`);

    return {
      ...data.Galaxy,
      GalaxyCluster: data.GalaxyCluster,
    };
  }

  async searchGalaxyClusters(
    search: string,
    galaxyType?: string
  ): Promise<MispGalaxyCluster[]> {
    const body: Record<string, unknown> = {
      searchall: search,
    };
    if (galaxyType) body.context = galaxyType;

    const data = await this.request<
      Array<{ GalaxyCluster: MispGalaxyCluster }>
    >("POST", "/galaxy_clusters/restSearch", body);
    return (data || []).map((c) => c.GalaxyCluster);
  }

  async attachGalaxyCluster(
    targetType: "event" | "attribute",
    targetId: string,
    galaxyClusterId: string
  ): Promise<unknown> {
    if (!ID_PATTERN.test(galaxyClusterId)) {
      throw new Error(`Invalid galaxyClusterId: ${JSON.stringify(galaxyClusterId)}`);
    }
    return this.request(
      "POST",
      `/galaxies/attachCluster/${encodeId(targetId, "targetId")}/${targetType}`,
      { Galaxy: { target_id: galaxyClusterId } }
    );
  }

  // --- Feeds ---

  async listFeeds(): Promise<MispFeed[]> {
    const data = await this.request<Array<{ Feed: MispFeed }>>(
      "GET",
      "/feeds"
    );
    return (data || []).map((f) => f.Feed);
  }

  async toggleFeed(
    feedId: string,
    enable: boolean
  ): Promise<{ message: string }> {
    return this.request<{ message: string }>(
      "POST",
      `/feeds/${enable ? "enable" : "disable"}/${encodeId(feedId, "feedId")}`
    );
  }

  async fetchFeed(feedId: string): Promise<{ message: string }> {
    return this.request<{ message: string }>(
      "GET",
      `/feeds/fetchFromFeed/${encodeId(feedId, "feedId")}`
    );
  }

  async cacheFeed(feedId: string): Promise<{ message: string }> {
    return this.request<{ message: string }>(
      "GET",
      `/feeds/cacheFeeds/${encodeId(feedId, "feedId")}`
    );
  }

  // --- Organisations ---

  async listOrganisations(
    scope: "local" | "external" | "all" = "all"
  ): Promise<MispOrganisation[]> {
    // scope is constrained by the TS type above
    const data = await this.request<
      Array<{ Organisation: MispOrganisation }>
    >("GET", `/organisations/index/scope:${scope}`);
    return (data || []).map((o) => o.Organisation);
  }

  async getOrganisation(orgId: string): Promise<MispOrganisation> {
    const data = await this.request<{ Organisation: MispOrganisation }>(
      "GET",
      `/organisations/view/${encodeId(orgId, "orgId")}`
    );
    return data.Organisation;
  }

  // --- Server ---

  async getVersion(): Promise<MispServerVersion> {
    return this.request<MispServerVersion>("GET", "/servers/getVersion");
  }

  async getServerSettings(): Promise<{ diagnostics?: unknown }> {
    try {
      return await this.request<{ diagnostics?: unknown }>(
        "GET",
        "/servers/serverSettings"
      );
    } catch (err) {
      // serverSettings requires site-admin. If the token lacks that permission
      // MISP returns 403; surface everything else so real failures aren't masked.
      const msg = err instanceof Error ? err.message : String(err);
      if (msg.startsWith("Insufficient permissions") || msg.startsWith("HTTP 403")) {
        return {};
      }
      throw err;
    }
  }

  async listSharingGroups(): Promise<MispSharingGroup[]> {
    const data = await this.request<{
      response: Array<{ SharingGroup: MispSharingGroup }>;
    }>("GET", "/sharing_groups");
    return (data.response || []).map((g) => g.SharingGroup);
  }

  async deleteEvent(eventId: string): Promise<{ message: string }> {
    return this.request<{ message: string }>(
      "POST",
      `/events/delete/${encodeId(eventId, "eventId")}`
    );
  }
}

// Re-export the tag type used above
import type { MispTag } from "./types.js";
