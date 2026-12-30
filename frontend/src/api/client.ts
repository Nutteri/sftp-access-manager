import type { ApiErrorBody } from "./types";

export type ApiClientConfig = {
  baseUrl: string;
  csrfToken?: string;
  rootId?: string;
  teamId?: string;
  readOnly?: boolean;
  onUnauthorized?: () => void;
  fetchImpl?: typeof fetch;
};

export type ApiRequestOptions = {
  method?: string;
  body?: unknown;
  headers?: HeadersInit;
  signal?: AbortSignal;
};

export class ApiError extends Error {
  readonly status: number;
  readonly detail: unknown;

  constructor(message: string, status: number, detail: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
  }
}

export type ApiClient = {
  request: <T>(path: string, options?: ApiRequestOptions) => Promise<T>;
};

export function createApiClient(config: ApiClientConfig): ApiClient {
  const baseUrl = normalizeBaseUrl(config.baseUrl);
  const fetchImpl = config.fetchImpl ?? fetch;

  async function request<T>(path: string, options: ApiRequestOptions = {}): Promise<T> {
    if (config.readOnly && !["GET","HEAD"].includes((options.method??"GET").toUpperCase())) {
      throw new ApiError("Your role has read-only access in this root.",403,null);
    }
    const headers = new Headers(options.headers);
    headers.set("Accept", "application/json");

    if (config.csrfToken) headers.set("X-CSRF-Token", config.csrfToken);
    if (config.rootId) headers.set("X-SFTP-Root", config.rootId);
    if (config.teamId && options.method && !path.startsWith("/ownership") && !path.startsWith("/auth/")) headers.set("X-SFTP-Team", config.teamId);
    if (path === "/auth/login") headers.set("X-SFTP-Login", "1");

    let body: BodyInit | undefined;
    if (options.body !== undefined) {
      headers.set("Content-Type", "application/json");
      body = JSON.stringify(options.body);
    }

    const response = await fetchImpl(buildUrl(baseUrl, path), {
      credentials: "same-origin",
      method: options.method ?? "GET",
      headers,
      body,
      signal: options.signal
    });

    if (!response.ok) {
      if (response.status === 401) config.onUnauthorized?.();
      throw await buildApiError(response);
    }

    if (response.status === 204) {
      return undefined as T;
    }

    const contentType = response.headers.get("content-type") ?? "";
    if (contentType.includes("application/octet-stream")) {
      return (await response.blob()) as T;
    }
    if (!contentType.includes("application/json")) {
      return undefined as T;
    }

    return (await response.json()) as T;
  }

  return { request };
}

async function buildApiError(response: Response): Promise<ApiError> {
  const contentType = response.headers.get("content-type") ?? "";
  if (contentType.includes("application/json")) {
    const body = (await response.json()) as ApiErrorBody;
    return new ApiError(errorMessage(body, response.status), response.status, body.detail ?? body);
  }

  const text = await response.text();
  return new ApiError(text || `Request failed with status ${response.status}`, response.status, text);
}

function errorMessage(body: ApiErrorBody, status: number): string {
  if (typeof body.message === "string" && body.message.length > 0) {
    return body.message;
  }
  if (typeof body.detail === "string" && body.detail.length > 0) {
    return body.detail;
  }
  if (Array.isArray(body.detail)) {
    return body.detail
      .map((item: unknown) => {
        if (typeof item === "object" && item !== null && "msg" in item) {
          return String((item as { msg: unknown }).msg);
        }
        return String(item);
      })
      .join("; ");
  }
  return `Request failed with status ${status}`;
}

function normalizeBaseUrl(baseUrl: string): string {
  return baseUrl.replace(/\/+$/, "");
}

function buildUrl(baseUrl: string, path: string): string {
  const normalizedPath = path.startsWith("/") ? path : `/${path}`;
  return `${baseUrl}${normalizedPath}`;
}
