import { createRoot } from "react-dom/client";
import { LocalHistory } from "../src/LocalHistory";
import { LocalOrders } from "../src/LocalOrders";
import "../src/style.css";
import "../src/india.css";

// Intentionally pending adapter: no fetch, backend, credentials or telemetry.
function pending(controller: AbortController): Promise<unknown> {
  return new Promise((_, reject) => {
    if (controller.signal.aborted) {
      reject(new DOMException("Cancelled", "AbortError"));
      return;
    }
    controller.signal.addEventListener(
      "abort",
      () => {
        reject(new DOMException("Cancelled", "AbortError"));
      },
      { once: true },
    );
  });
}

createRoot(document.getElementById("root")!).render(
  <main style={{ maxWidth: 960, margin: "24px auto", padding: "0 20px" }}>
    <h1>Loading presentation review</h1>
    <p role="note">
      UI TEST ONLY · Requests are deliberately held pending in memory. No live
      source is connected and no readings are supplied. Component copy below
      belongs to the measured workspace; this page is not measurement evidence.
    </p>
    <LocalHistory load={pending} />
    <LocalOrders load={pending} />
  </main>,
);
