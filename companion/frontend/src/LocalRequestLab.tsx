import { useEffect, useRef, useState } from "react";
import { z } from "./schema";

export type BusinessRequest = {
  route: "catalog" | "checkout";
  sku: number;
  quantity: number;
};
const product = z.object({
  sku: z.number().int(),
  name: z.string().max(256),
  price_cents: z.number().int().nonnegative(),
  etag: z.string().max(256),
});
const receipt = z.object({
  order_id: z.number().int().positive().safe(),
  committed: z.literal(true),
});

export function LocalRequestLab({
  send,
}: {
  send: (
    controller: AbortController,
    payload: BusinessRequest,
  ) => Promise<unknown>;
}) {
  const [sku, setSku] = useState("1");
  const [quantity, setQuantity] = useState("1");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState("");
  const [error, setError] = useState("");
  const active = useRef<AbortController | null>(null);
  useEffect(() => () => active.current?.abort(), []);
  async function run(route: BusinessRequest["route"]) {
    if (active.current) return;
    if (!/^\d+$/.test(sku) || Number(sku) > 255 || !/^[1-5]$/.test(quantity)) {
      setError("Choose an item from 0 to 255 and a quantity from 1 to 5.");
      return;
    }
    const controller = new AbortController();
    active.current = controller;
    setBusy(true);
    setError("");
    setResult("");
    try {
      const raw = await send(controller, {
        route,
        sku: Number(sku),
        quantity: Number(quantity),
      });
      if (controller.signal.aborted) return;
      if (route === "catalog") {
        const value = product.parse(raw);
        setResult(
          `${value.name} · item ${value.sku} · ${value.price_cents} demo cents per unit. Catalogue response received from the real cache-backed application.`,
        );
      } else {
        const value = receipt.parse(raw);
        setResult(
          `Order ${value.order_id} committed to the local SQLite database: item ${Number(sku)}, quantity ${Number(quantity)}. No payment or external order was made.`,
        );
      }
    } catch (e) {
      if (!controller.signal.aborted)
        setError(
          (e instanceof Error ? e.message : "Request failed.") +
            (route === "checkout"
              ? " The outcome may be unknown; an order may have committed. Nothing is retried automatically."
              : " No automatic retry was made."),
        );
    } finally {
      if (!controller.signal.aborted) {
        setBusy(false);
        active.current = null;
      }
    }
  }
  return (
    <section
      className="workload-guide local-request-lab"
      aria-label="Real application request workbench"
    >
      <h3>Try the application yourself</h3>
      <p>
        Send a real catalogue request or commit a local demo order. These
        operations contribute to the same measured traffic, cache and SQLite
        counters as the generator. Active fault profiles apply here too.
      </p>
      <div className="workload-actions">
        <label>
          Item number
          <input
            aria-label="Local item number"
            type="number"
            min="0"
            max="255"
            step="1"
            value={sku}
            disabled={busy}
            onChange={(e) => setSku(e.target.value)}
          />
        </label>
        <label>
          Quantity
          <input
            aria-label="Local order quantity"
            type="number"
            min="1"
            max="5"
            step="1"
            value={quantity}
            disabled={busy}
            onChange={(e) => setQuantity(e.target.value)}
          />
        </label>
        <button disabled={busy} onClick={() => run("catalog")}>
          Read catalogue item
        </button>
        <button disabled={busy} onClick={() => run("checkout")}>
          Commit local demo order
        </button>
      </div>
      {busy && (
        <p role="status" aria-busy="true">
          Waiting for the real application…
        </p>
      )}
      {result && <p role="status">{result}</p>}
      {error && <p role="alert">{error}</p>}
      <p>
        No real money, customer data or external service is involved. Refresh
        the snapshot or follow measured history to inspect the effect.
      </p>
    </section>
  );
}
