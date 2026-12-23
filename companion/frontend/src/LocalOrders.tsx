import { useEffect, useRef, useState } from "react";
import { z } from "./schema";

const timestamp = z.number().positive().max(8640000000000);
const ledgerSchema = z
  .object({
    observed_at: timestamp,
    instance: z.string().regex(/^[a-f0-9]{32}$/),
    retained: z.number().int().min(0).max(5000),
    limit: z.literal(25),
    orders: z
      .array(
        z.object({
          id: z.number().int().positive().safe(),
          created_at: timestamp,
          sku: z.number().int().min(0).max(255),
          quantity: z.number().int().min(1).max(5),
          total_cents: z.number().int().nonnegative().safe(),
        }),
      )
      .max(25),
  })
  .refine(
    (value) =>
      value.orders.length === Math.min(value.retained, value.limit) &&
      value.orders.every(
        (order, index) =>
          order.created_at <= value.observed_at &&
          (index === 0 || order.id < value.orders[index - 1].id),
      ),
    "Inconsistent order ledger",
  );

export function LocalOrders({
  load,
}: {
  load: (controller: AbortController) => Promise<unknown>;
}) {
  const [ledger, setLedger] = useState<z.infer<typeof ledgerSchema>>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const active = useRef<AbortController | null>(null);
  useEffect(() => () => active.current?.abort(), []);
  async function refresh() {
    if (active.current) return;
    const controller = new AbortController();
    active.current = controller;
    setBusy(true);
    setError("");
    try {
      const value = ledgerSchema.parse(await load(controller));
      if (!controller.signal.aborted) setLedger(value);
    } catch {
      if (!controller.signal.aborted)
        setError(
          "Could not read the order ledger. Any rows below are the previous read, not current state. No retry was made.",
        );
    } finally {
      if (!controller.signal.aborted) {
        active.current = null;
        setBusy(false);
      }
    }
  }
  return (
    <section
      className="workload-guide local-order-ledger"
      aria-label="Durable local order ledger"
    >
      <h3>What survived the restart?</h3>
      <p>
        Read the newest 25 committed SQLite orders, including generated and
        manual checkouts. These are demo transactions, not payments. Inspection
        does not add business requests.
      </p>
      <button disabled={busy} onClick={refresh}>
        {busy ? "Reading SQLite…" : "Read committed orders"}
      </button>
      {busy && (
        <div className="workload-loading" aria-busy="true">
          <p role="status">Loading durable orders…</p>
          {!ledger && (
            <div aria-hidden="true" className="ledger-skeleton">
              <span className="skeleton-bar large" />
              <span className="skeleton-bar" />
              <span className="skeleton-bar large" />
            </div>
          )}
        </div>
      )}
      {error && <p role="alert">{error}</p>}
      {!ledger && !busy && !error && (
        <p>No ledger read yet. Commit an order above, then read it here.</p>
      )}
      {ledger && (
        <>
          <p role="status">
            Showing {ledger.orders.length} of {ledger.retained} retained orders
            · read at {new Date(ledger.observed_at * 1000).toISOString()}.
          </p>
          <p>
            Application instance: <code>{ledger.instance}</code>. A restart
            changes this identity, not the retained orders. At most 5,000 orders
            are retained; older rows are removed. Refresh explicitly after
            checkout or restart.
          </p>
          {ledger.orders.length === 0 ? (
            <p>No orders have been committed in this store.</p>
          ) : (
            <>
              <p className="ledger-scroll-hint" id="ledger-scroll-hint">
                More columns may be off-screen. Swipe horizontally, or focus the
                table and use Left/Right.
              </p>
              <div
                className="table-scroll"
                tabIndex={0}
                role="region"
                aria-label="Committed orders table"
                aria-describedby="ledger-scroll-hint"
              >
                <table>
                  <caption>
                    Latest committed demo orders · newest ID first
                  </caption>
                  <thead>
                    <tr>
                      <th scope="col">Order</th>
                      <th scope="col">Committed (UTC)</th>
                      <th scope="col">Item</th>
                      <th scope="col">Quantity</th>
                      <th scope="col">Total (demo cents)</th>
                    </tr>
                  </thead>
                  <tbody>
                    {ledger.orders.map((order) => (
                      <tr key={order.id}>
                        <th scope="row">{order.id}</th>
                        <td>
                          {new Date(order.created_at * 1000).toISOString()}
                        </td>
                        <td>{order.sku}</td>
                        <td>{order.quantity}</td>
                        <td>{order.total_cents}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </>
      )}
    </section>
  );
}
