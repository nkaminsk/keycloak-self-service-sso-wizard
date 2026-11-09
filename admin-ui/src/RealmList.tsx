import {
  Alert, Button, EmptyState, EmptyStateBody, FormSelect, FormSelectOption, Label,
  PageSection, Spinner, Title, Toolbar, ToolbarContent, ToolbarItem,
} from "@patternfly/react-core";
import { Table, Tbody, Td, Th, Thead, Tr } from "@patternfly/react-table";
import type Keycloak from "keycloak-js";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AdminApi, AdminApiError, listRealms, safeAdminError } from "./api";
import { formatExpiry, linkScopeLabel, statusColor, statusLabel } from "./format";
import type { RealmSummary, SetupLink } from "./types";

export type LinkLocation = { id: string; first: number; max: number };
type RealmLinks = {
  realm: RealmSummary;
  items: { link: SetupLink; location: LinkLocation }[];
  nextFirst: number;
  hasMore: boolean;
  forbidden?: boolean;
  error?: boolean;
};
type LandingContext = { serverBaseUrl: string; keycloak: Keycloak; principal: string };
type LandingState = {
  context: LandingContext;
  realms: RealmLinks[];
  busy: boolean;
  error?: string;
};
const PAGE_SIZE = 20;
const CONCURRENCY = 3;
// A normal access-token refresh is safe; responses from a replaced login are not.
const principalKey = (keycloak: Keycloak) => JSON.stringify([
  keycloak.subject, keycloak.tokenParsed?.sub, keycloak.tokenParsed?.iss, keycloak.sessionId,
]);

/** Master-panel landing: one active-link page per realm, with explicit loading of later pages. */
export function RealmList({
  serverBaseUrl,
  keycloak,
  onSelect,
  onOpenLink,
}: {
  serverBaseUrl: string;
  keycloak: Keycloak;
  onSelect: (realm: string) => void;
  onOpenLink: (realm: string, location: LinkLocation) => void;
}) {
  const principal = principalKey(keycloak);
  const context = useMemo(() => ({ serverBaseUrl, keycloak, principal }), [serverBaseUrl, keycloak, principal]);
  const [state, setState] = useState<LandingState>();
  const requestVersion = useRef(0);
  const requestSlots = useRef({ active: 0, waiting: [] as (() => void)[] });
  const current = state?.context === context ? state : undefined;

  const loadPages = useCallback(async (realms: RealmLinks[], version: number) => {
    const isCurrent = () => requestVersion.current === version && principalKey(keycloak) === principal;
    let next = 0;
    await Promise.all(Array.from({ length: Math.min(CONCURRENCY, realms.length) }, async () => {
      while (next < realms.length && isCurrent()) {
        const entry = realms[next++];
        const slots = requestSlots.current;
        if (slots.active >= CONCURRENCY) await new Promise<void>(resolve => slots.waiting.push(resolve));
        else slots.active++;
        try {
          if (!isCurrent()) return;
          const page = await new AdminApi(serverBaseUrl, entry.realm.realm, keycloak).listLinks(entry.nextFirst, PAGE_SIZE, undefined, { activeOnly: true });
          if (!isCurrent()) return;
          const location = { first: page.first, max: PAGE_SIZE };
          const items = [...entry.items.filter(item => !page.items.some(link => link.id === item.link.id)),
            ...page.items.map(link => ({ link, location: { ...location, id: link.id } }))];
          const nextFirst = page.first + page.items.length;
          setState(previous => previous?.context !== context ? previous : {
            ...previous,
            realms: previous.realms.map(item => item.realm.realm === entry.realm.realm
              ? { ...entry, items, nextFirst, hasMore: page.items.length > 0 && nextFirst < page.total, error: false }
              : item),
          });
        } catch (error) {
          if (!isCurrent()) return;
          const forbidden = error instanceof AdminApiError && error.status === 403;
          setState(previous => previous?.context !== context ? previous : {
            ...previous,
            realms: previous.realms.map(item => item.realm.realm === entry.realm.realm
              ? { ...entry, items: forbidden ? [] : entry.items, forbidden, error: !forbidden, hasMore: false }
              : item),
          });
        } finally {
          const waiting = slots.waiting.shift();
          if (waiting) waiting();
          else slots.active--;
        }
      }
    }));
    if (isCurrent()) setState(previous => previous?.context === context ? { ...previous, busy: false } : previous);
  }, [context, serverBaseUrl, keycloak, principal]);

  const refresh = useCallback(async () => {
    const version = ++requestVersion.current;
    const isCurrent = () => requestVersion.current === version && principalKey(keycloak) === principal;
    setState({ context, realms: [], busy: true });
    try {
      const realms = (await listRealms(serverBaseUrl, keycloak))
        .sort((a, b) => a.realm.localeCompare(b.realm))
        .map(realm => ({ realm, items: [], nextFirst: 0, hasMore: false }));
      if (!isCurrent()) return;
      setState({ context, realms, busy: true });
      await loadPages(realms, version);
    } catch (error) {
      if (!isCurrent()) return;
      setState({ context, realms: [], busy: false, error: error instanceof AdminApiError && error.status === 403
        ? "You don't have permission to list realms."
        : safeAdminError(error, "Could not load realms.") });
    }
  }, [context, serverBaseUrl, keycloak, principal, loadPages]);

  useEffect(() => {
    const request = requestVersion;
    void refresh();
    return () => { request.current++; };
  }, [refresh]);

  const visibleRealms = current?.realms.filter(entry => !entry.forbidden) ?? [];
  const rows = visibleRealms.flatMap(entry => entry.items.map(item => ({ realm: entry.realm.realm, ...item })));
  const failedRealms = visibleRealms.filter(entry => entry.error).map(entry => entry.realm.realm);
  const hasMore = visibleRealms.some(entry => entry.hasMore);
  const busy = !current || current.busy;
  const incomplete = failedRealms.length > 0;

  return (
    <>
      <PageSection variant="light" className="sso-page-heading">
        <div>
          <div className="sso-eyebrow">SSO administration</div>
          <Title headingLevel="h1" size="2xl">Setup links</Title>
          <p>Active setup links across the realms you can access.</p>
          <p className="sso-field-hint">Filter by realm to create links or manage connections, profiles and settings.</p>
        </div>
        <span className="sso-scope">All realms</span>
      </PageSection>
      <PageSection className="sso-sheet">
        <Toolbar>
          <ToolbarContent>
            <ToolbarItem>
              <FormSelect aria-label="Filter by realm" value="" onChange={(_event, realm) => { if (realm) onSelect(realm); }} style={{ width: "18rem" }}>
                <FormSelectOption value="" label="All realms" />
                {visibleRealms.map(({ realm }) => <FormSelectOption key={realm.realm} value={realm.realm} label={realm.displayName ? `${realm.realm} — ${realm.displayName}` : realm.realm} />)}
              </FormSelect>
            </ToolbarItem>
            <ToolbarItem><Label color="blue">Active</Label></ToolbarItem>
            <ToolbarItem><Button variant="link" onClick={() => void refresh()}>Refresh</Button></ToolbarItem>
          </ToolbarContent>
        </Toolbar>
        {current?.error && <Alert variant="danger" isInline title={current.error} />}
        {incomplete && <Alert variant="warning" isInline title={`Could not load setup links for ${failedRealms.join(", ")}. Results are incomplete.`}>Refresh to try again.</Alert>}
        <p role="status" aria-live="polite" className="sso-field-hint">
          {busy && <Spinner size="sm" aria-label="Loading active setup links" />} {`Showing ${rows.length} active setup link${rows.length === 1 ? "" : "s"}.`}
          {busy ? " Loading realms…" : incomplete || current?.error ? " Results are incomplete." : hasMore ? " More links are available." : ""}
        </p>
        {rows.length > 0 ? (
          <div className="sso-table-wrap" role="region" aria-label="Active setup links table" tabIndex={0}>
            <Table aria-label="Active setup links" variant="compact">
              <Thead><Tr><Th>Realm</Th><Th>Organizations</Th><Th>Connection</Th><Th>Task</Th><Th>Status</Th><Th>Expires</Th><Th screenReaderText="Actions" /></Tr></Thead>
              <Tbody>{rows.map(({ realm, link, location }) => (
                <Tr key={`${realm}:${link.id}`}>
                  <Td dataLabel="Realm">{realm}</Td>
                  <Td dataLabel="Organizations"><span title={(link.organizationIds ?? (link.organizationId ? [link.organizationId] : [])).join(", ") || undefined}>{link.organizationDisplayName || linkScopeLabel(link)}</span></Td>
                  <Td dataLabel="Connection">{link.targetIdentityProviderAlias || (link.pendingIdentityProviderAlias ? `Draft: ${link.pendingIdentityProviderAlias}` : "Pending setup")}</Td>
                  <Td dataLabel="Task">{link.purpose === "MAINTAIN" ? "Update connection" : link.purpose === "ROTATE_CREDENTIALS" ? "Update credentials only" : link.purpose === "PROVISION" ? "Add provisioning" : "New connection"}</Td>
                  <Td dataLabel="Status"><Label color={statusColor(link.status)}>{statusLabel(link.status)}</Label></Td>
                  <Td dataLabel="Expires">{formatExpiry(link.expiresAt)}</Td>
                  <Td dataLabel="Actions"><Button variant="link" isInline onClick={() => onOpenLink(realm, location)}>View details</Button></Td>
                </Tr>
              ))}</Tbody>
            </Table>
          </div>
        ) : !busy && !current?.error && !incomplete ? (
          <EmptyState>
            <Title headingLevel="h2" size="lg">No active setup links</Title>
            <EmptyStateBody>Filter by realm to create a link or view links with another status.</EmptyStateBody>
          </EmptyState>
        ) : null}
        {hasMore && <Button className="sso-bottom" variant="secondary" isDisabled={busy} onClick={() => {
          if (!current || current.busy) return;
          const version = ++requestVersion.current;
          setState({ ...current, busy: true });
          void loadPages(visibleRealms.filter(entry => entry.hasMore), version);
        }}>Load more active links</Button>}
      </PageSection>
    </>
  );
}
