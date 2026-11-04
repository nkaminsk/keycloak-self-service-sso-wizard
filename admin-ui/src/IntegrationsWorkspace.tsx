import { ContextHelp } from "./ContextHelp";
import { Alert, Button, Title } from "@patternfly/react-core";
import { useCallback, useEffect, useRef, useState } from "react";
import { safeAdminError, type AdminApi } from "./api";
import type { DeliveryStatus, IntegrationEvent, OutboxStatus } from "./types";

export function IntegrationsWorkspace({ api, organizationId }: { api: AdminApi; organizationId?: string }) {
  return <IntegrationHistory key={organizationId ?? "realm"} api={api} organizationId={organizationId} />;
}
function IntegrationHistory({ api, organizationId }: { api: AdminApi; organizationId?: string }) {
  const [history, setHistory] = useState<{ api: AdminApi; snapshot: OutboxStatus; events: IntegrationEvent[]; deliveries: DeliveryStatus[] }>();
  const current = history?.api === api ? history : undefined;
  const snapshot = current?.snapshot;
  const events = current?.events ?? [];
  const deliveries = current?.deliveries ?? [];
  const [error, setError] = useState<string>();
  const [refreshing, setRefreshing] = useState(false);
  const request = useRef(0);
  const refresh = useCallback(async () => {
    const version = ++request.current;
    setRefreshing(true); setError(undefined);
    try {
      const [recent, recentDeliveries, health] = await Promise.all([api.listIntegrationEvents(organizationId), api.listDeliveries(organizationId), api.outboxStatus(organizationId)]);
      if (version !== request.current) return;
      setHistory({ api, snapshot: health,
        events: [...recent].sort((a, b) => b.occurredAt - a.occurredAt || b.id.localeCompare(a.id)),
        deliveries: [...recentDeliveries].sort((a, b) => b.occurredAt - a.occurredAt || b.id.localeCompare(a.id)),
      });
    } catch (reason) { if (version === request.current) setError(safeAdminError(reason, "Could not load integration history.")); }
    finally { if (version === request.current) setRefreshing(false); }
  }, [api, organizationId]);
  useEffect(() => { void refresh(); const active = request; return () => { active.current++; }; }, [refresh]);
  return <section className="sso-workspace" aria-label="Integration history">
    <div className="sso-section-heading"><Title headingLevel="h2" size="xl">Notification history</Title><ContextHelp label="integration events and webhooks">Events report setup and organization lifecycle changes without identity claim values or credentials. Event history is recorded independently of the optional shared realm notification configured in Realm settings.</ContextHelp></div><p>{organizationId ? "Events and notification deliveries for the selected organization, newest first." : "Events and notification deliveries across the current realm, including realm connections, newest first."}</p>
    {error && <Alert variant="danger" isInline title={error} role="alert" />}
    <section aria-label="Webhook delivery health" aria-busy={refreshing} className="sso-top">
      <div className="sso-section-heading"><Title headingLevel="h3" size="lg">Delivery status</Title><ContextHelp label="delivery history">Failed deliveries exhausted their attempts, including attempts to disabled destinations. Expired deliveries exceeded the delivery window. Active sends finish before expiry. History is kept from completion; cleanup may retain referenced records longer.</ContextHelp><Button variant="secondary" isDisabled={refreshing} onClick={() => void refresh()}>Refresh status</Button></div>
      {snapshot ? <>
        <p>Pending: {snapshot.pending} · Retrying: {snapshot.retrying} · Sending: {snapshot.leased}</p>
        <p>Delivered: {snapshot.delivered} · Failed: {snapshot.failed} · Expired: {snapshot.expired}</p>
        <p>{snapshot.oldestOutstandingAt === null ? "No outstanding deliveries." : <>Oldest outstanding event: {snapshot.oldestOutstandingAgeSeconds} seconds old (<time dateTime={new Date(snapshot.oldestOutstandingAt * 1000).toISOString()}>{new Date(snapshot.oldestOutstandingAt * 1000).toLocaleString()}</time>).</>}</p>
        <p>History: {snapshot.policy.historyDays} days. Delivery window: {snapshot.policy.expiryDays} days.</p>
      </> : <p>Delivery status is not loaded.</p>}
    </section>
    <Title headingLevel="h3" size="lg" className="sso-top-lg">Recent events</Title><div className="sso-table-wrap" role="region" aria-label="Recent events" tabIndex={0}>{events.length ? <table className="sso-data-table"><thead><tr><th>Time</th><th>Resource</th><th>Organization</th><th>Category</th><th>Status</th></tr></thead><tbody>{events.map(event => <tr key={event.id}><td><time dateTime={new Date(event.occurredAt * 1000).toISOString()}>{new Date(event.occurredAt * 1000).toLocaleString()}</time></td><td>{event.resourceId}</td><td>{event.organizationId ?? "Realm"}</td><td>{event.category}</td><td>{event.status}</td></tr>)}</tbody></table> : <p>No recent events.</p>}</div>
    <Title headingLevel="h3" size="lg" className="sso-top-lg">Notification deliveries</Title><div className="sso-table-wrap" role="region" aria-label="Webhook deliveries" tabIndex={0}>{deliveries.length ? <table className="sso-data-table"><thead><tr><th>Event time</th><th>Notification ID</th><th>Organization</th><th>Status</th><th>Attempts</th><th>Last HTTP status <ContextHelp label="HTTP delivery status">The receiving server’s latest HTTP response code. A dash means no HTTP response was recorded.</ContextHelp></th></tr></thead><tbody>{deliveries.map(delivery => <tr key={delivery.id}><td><time dateTime={new Date(delivery.occurredAt * 1000).toISOString()}>{new Date(delivery.occurredAt * 1000).toLocaleString()}</time></td><td>{delivery.webhookId}</td><td>{delivery.organizationId ?? "Realm"}</td><td>{delivery.state}</td><td>{delivery.attempts}</td><td>{delivery.lastHttpStatus ?? "—"}</td></tr>)}</tbody></table> : <p>No deliveries yet.</p>}</div>
  </section>;
}
