import { LocalHistory } from "./LocalHistory";
import { LocalOrders } from "./LocalOrders";
import { LocalRequestLab, type BusinessRequest } from "./LocalRequestLab";

export default function LocalApplicationPanels({
  history,
  requests,
  load,
  send,
  orders,
  loadOrders,
}: {
  history: boolean;
  requests: boolean;
  orders: boolean;
  loadOrders: (controller: AbortController) => Promise<unknown>;
  load: (controller: AbortController) => Promise<unknown>;
  send: (
    controller: AbortController,
    payload: BusinessRequest,
  ) => Promise<unknown>;
}) {
  return (
    <>
      {history && <LocalHistory load={load} />}
      {requests && <LocalRequestLab send={send} />}
      {orders && <LocalOrders load={loadOrders} />}
    </>
  );
}
