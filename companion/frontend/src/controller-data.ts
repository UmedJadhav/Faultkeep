import { z } from "./schema";

const text = z.string().max(256);
const id = text.min(1).regex(/^[A-Za-z0-9_.:-]+$/);
const decimal = z.string().regex(/^(0|[1-9][0-9]{0,19})$/);
const count = z.number().int().nonnegative().safe();
export const sessionSchema = z.object({
  actor: text.min(1),
  platform_admin: z.boolean(),
  inspection_version: z.literal(1).optional(),
});
export const projectSchema = z.object({ id, name: text });
export const serviceSchema = z.object({
  id,
  name: text,
  desired_generation: decimal,
  observed_generation: decimal,
  desired_replicas: count,
  assigned_replicas: count,
  ready_replicas: count,
  observed_at_ms: z.null(),
});
export const placementSchema = z.object({
  id,
  service_id: id,
  revision_id: id,
  replica_ordinal: count,
  generation: decimal,
});
export const nodeSchema = z.object({
  id,
  state: text,
  agent_version: text.nullable(),
  observed_at_ms: count.max(8_640_000_000_000_000).nullable(),
});
export const pageSchema = <T extends z.ZodType>(row: T) =>
  z.object({
    rows: z.array(row).max(100),
    next: id.nullable(),
    partial: z.boolean(),
  });
export type ControllerPage<T> = {
  rows: T[];
  next: string | null;
  partial: boolean;
  after: string | null;
  received: number;
};
export function parseControllerPage<T extends z.ZodType<{ id: string }>>(
  row: T,
  value: unknown,
  after: string | null,
): ControllerPage<z.output<T>> {
  const page = pageSchema(row).parse(value);
  let previous = after ?? "";
  for (const item of page.rows) {
    if (item.id <= previous)
      throw new ControllerError(
        "invalid",
        "The controller returned a non-progressing page.",
      );
    previous = item.id;
  }
  if (
    page.partial !== (page.next !== null) ||
    (page.next !== null && (!page.rows.length || page.next !== previous))
  ) {
    throw new ControllerError(
      "invalid",
      "The controller returned an inconsistent page cursor.",
    );
  }
  return { ...page, after, received: Date.now() };
}
export type Session = z.infer<typeof sessionSchema>;
export type Project = z.infer<typeof projectSchema>;
export type Service = z.infer<typeof serviceSchema>;
export type Placement = z.infer<typeof placementSchema>;
export type InventoryNode = z.infer<typeof nodeSchema>;
export type Query =
  | import("./controller-inspection-data").InspectionQuery
  | { kind: "session" }
  | {
      kind: "projects" | "platform_inventory";
      after: string | null;
      limit: number;
    }
  | {
      kind: "services" | "placements";
      project_id: string;
      after: string | null;
      limit: number;
    };

export class ControllerError extends Error {
  constructor(
    public kind: "denied" | "unavailable" | "invalid" | "transport" | "expired",
    message: string,
  ) {
    super(message);
  }
}
export interface ControllerAdapter {
  read(query: Query, token: string, signal: AbortSignal): Promise<unknown>;
}

export const controllerAdapter: ControllerAdapter = {
  async read(query, token, signal) {
    if (location.protocol !== "https:")
      throw new ControllerError(
        "transport",
        "Open the companion on the controller’s HTTPS address. A trusted client certificate is required.",
      );
    if (!token || token.length > 16384 || /[\r\n]/.test(token))
      throw new ControllerError(
        "denied",
        "Provide a valid short-lived access token.",
      );
    const request_id = crypto.randomUUID();
    const timeout = new AbortController();
    const abort = () => timeout.abort();
    signal.addEventListener("abort", abort, { once: true });
    if (signal.aborted) timeout.abort();
    const timer = setTimeout(abort, 10000);
    try {
      const response = await fetch("/v1/companion", {
        method: "POST",
        credentials: "same-origin",
        cache: "no-store",
        redirect: "error",
        signal: timeout.signal,
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ schema_version: 1, request_id, query }),
      });
      if (response.status === 401 || response.status === 403)
        throw new ControllerError(
          "denied",
          "Access denied. The token may be expired or revoked, the client certificate may not match, or this project is not granted.",
        );
      if (response.status === 409)
        throw new ControllerError(
          "expired",
          "This observation has expired. Refresh inspection to load the latest evidence.",
        );
      if (!response.ok)
        throw new ControllerError(
          "unavailable",
          "The controller could not provide this view. Retry after checking the connection.",
        );
      if (!response.headers.get("content-type")?.startsWith("application/json"))
        throw new ControllerError(
          "invalid",
          "The controller returned an unsupported response.",
        );
      const reader = response.body?.getReader();
      if (!reader)
        throw new ControllerError(
          "invalid",
          "The controller returned no response.",
        );
      let bytes = 0;
      const decoder = new TextDecoder("utf-8", { fatal: true });
      let body = "";
      try {
        while (true) {
          const part = await reader.read();
          if (part.done) break;
          bytes += part.value.byteLength;
          if (bytes > 256 * 1024) {
            await reader.cancel();
            throw new ControllerError(
              "invalid",
              "The response exceeded the inspection limit.",
            );
          }
          body += decoder.decode(part.value, { stream: true });
        }
        body += decoder.decode();
      } finally {
        reader.releaseLock();
      }
      const envelope = z
        .object({
          schema_version: z.literal(1),
          request_id: z.literal(request_id),
          served_at_ms: count,
          source: z.literal("authenticated_controller"),
          result: z.unknown(),
        })
        .parse(JSON.parse(body));
      return envelope.result;
    } catch (error) {
      if (error instanceof ControllerError) throw error;
      throw new ControllerError(
        "transport",
        "Could not establish an authenticated controller connection. Check the client certificate, token and network.",
      );
    } finally {
      clearTimeout(timer);
      signal.removeEventListener("abort", abort);
    }
  },
};
