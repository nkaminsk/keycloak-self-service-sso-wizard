import {
  Alert, Button, Checkbox, FormSelect, FormSelectOption, Spinner, TextInput,
  type FormSelectProps,
} from "@patternfly/react-core";
import { useEffect, useId, useMemo, useState } from "react";
import { safeAdminError, type AdminApi } from "./api";
import type { OrganizationSummary } from "./types";

const PAGE_SIZE = 20;
export const MAX_LINK_ORGANIZATIONS = 50;
const EMPTY_ORGANIZATIONS: OrganizationSummary[] = [];

function useOrganizationDirectory(
  api: AdminApi | undefined,
  organizations: OrganizationSummary[],
  selectedIds: string[],
) {
  const [search, setSearch] = useState("");
  const [anchors, setAnchors] = useState<string[]>([]);
  const page = anchors.length;
  const after = anchors.at(-1);
  const context = JSON.stringify([search, page]);
  const remote = typeof api?.listOrganizations === "function";
  const [result, setResult] = useState<{
    api: AdminApi; context: string; items: OrganizationSummary[]; error?: string;
  }>();
  const [selectedNames, setSelectedNames] = useState<{
    api: AdminApi | undefined; items: OrganizationSummary[];
  }>();
  useEffect(() => {
    setSearch("");
    setAnchors([]);
  }, [api]);
  useEffect(() => {
    if (!remote || !api) return;
    let active = true;
    const timer = window.setTimeout(() => {
      (after ? api.listOrganizations(0, PAGE_SIZE, search.trim(), after) : api.listOrganizations(0, PAGE_SIZE, search.trim()))
        .then((items) => {
          if (active) setResult({ api, context, items });
        })
        .catch((reason) => {
          if (active) setResult({
            api, context, items: [],
            error: safeAdminError(reason, "Could not load organizations."),
          });
        });
    }, search ? 200 : 0);
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [api, remote, context, after, search]);
  const current = result?.api === api && result?.context === context ? result : undefined;
  const matches = useMemo(() => remote ? undefined : organizations.filter((org) =>
    `${org.name} ${org.alias ?? ""}`.toLowerCase().includes(search.trim().toLowerCase()),
  ), [remote, organizations, search]);
  const items = useMemo(() => remote ? current?.items : matches!.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE),
    [remote, current?.items, matches, page]);
  const selectedKey = JSON.stringify(selectedIds);
  // Keep only selected labels; the directory response itself contains at most one page.
  useEffect(() => {
    const ids = JSON.parse(selectedKey) as string[];
    setSelectedNames((previous) => {
      const available = [
        ...(previous && previous.api === api ? previous.items : []), ...organizations, ...(items ?? []),
      ];
      const names = new Map(available.filter((org) => ids.includes(org.id)).map((org) => [org.id, org]));
      return { api, items: [...names.values()] };
    });
  }, [api, organizations, items, selectedKey]);
  const selected = selectedIds.map((id) =>
    items?.find((org) => org.id === id) ??
    organizations.find((org) => org.id === id) ??
    (selectedNames && selectedNames.api === api ? selectedNames.items.find((org) => org.id === id) : undefined) ??
    { id, name: id, domains: [] },
  );
  return {
    search, page, items, selected, error: remote ? current?.error : undefined,
    hasNext: matches ? (page + 1) * PAGE_SIZE < matches.length : items?.length === PAGE_SIZE,
    searchFor: (value: string) => { setSearch(value); setAnchors([]); },
    previous: () => setAnchors(old => old.slice(0, -1)),
    next: () => { if (items?.length) setAnchors(old => [...old, items[items.length - 1].id]); },
  };
}

function DirectoryPaging({ directory }: { directory: ReturnType<typeof useOrganizationDirectory> }) {
  return <div className="sso-actions sso-organization-paging">
    <Button variant="secondary" aria-label="Previous available organizations"
      isDisabled={directory.page === 0 || !directory.items} onClick={directory.previous}>Previous</Button>
    <span>Page {directory.page + 1}</span>
    <Button variant="secondary" aria-label="Next available organizations"
      isDisabled={!directory.hasNext || !directory.items} onClick={directory.next}>Next</Button>
  </div>;
}

/** A bounded selection; paging and searching never discard checked organizations. */
export function OrganizationPicker({
  api, organizations = EMPTY_ORGANIZATIONS, selectedIds, linkedIds = [], excludedIds = [],
  reservedCount = 0, onChange,
}: {
  api?: AdminApi;
  organizations?: OrganizationSummary[];
  selectedIds: string[];
  linkedIds?: string[];
  excludedIds?: string[];
  reservedCount?: number;
  onChange: (ids: string[], organizations: OrganizationSummary[]) => void;
}) {
  const id = useId();
  const directory = useOrganizationDirectory(api, organizations, selectedIds);
  const atLimit = selectedIds.length + reservedCount >= MAX_LINK_ORGANIZATIONS;
  const choices = directory.items?.filter((org) => !excludedIds.includes(org.id));
  const change = (ids: string[]) => onChange(ids, ids.flatMap((id) => {
    const organization = directory.selected.find((org) => org.id === id) ?? directory.items?.find((org) => org.id === id);
    return organization ? [organization] : [];
  }));
  return <div className="sso-organization-picker">
    <TextInput aria-label="Search available organizations" id={`${id}-search`}
      value={directory.search} placeholder="Search by organization name or alias"
      onChange={(_event, value) => directory.searchFor(value)} />
    <p className="sso-field-hint" role="status">
      {selectedIds.length + reservedCount} of {MAX_LINK_ORGANIZATIONS} organizations selected (plugin limit)
    </p>
    {directory.selected.length > 0 && <div className="sso-organization-selected" role="group" aria-label="Selected organizations">
      {directory.selected.map((org) => <Button key={org.id} variant="secondary"
        aria-label={`Remove ${org.name}`} onClick={() => change(selectedIds.filter((value) => value !== org.id))}>
        {org.name} <span aria-hidden="true">×</span>
      </Button>)}
    </div>}
    {directory.error ? <Alert variant="danger" isInline title={directory.error} /> : !choices ? (
      <Spinner aria-label="Loading available organizations" />
    ) : <>
      <div className="sso-organization-choices" role="group" aria-label="Available organizations">
        {choices.map((org) => <Checkbox key={org.id} id={`${id}-${org.id}`} label={org.name}
          description={org.alias || org.id} isChecked={linkedIds.includes(org.id) || selectedIds.includes(org.id)}
          isDisabled={linkedIds.includes(org.id) || (atLimit && !selectedIds.includes(org.id))}
          onChange={(_event, checked) => change(checked ? [...selectedIds, org.id] : selectedIds.filter((value) => value !== org.id))} />)}
        {!choices.length && <p>No organizations found.</p>}
      </div>
      <DirectoryPaging directory={directory} />
    </>}
  </div>;
}

/** Searchable single-organization filter with a stable, bounded native combobox. */
export function OrganizationSelect({
  api, organizations = EMPTY_ORGANIZATIONS, value, onChange, label,
  fixedOptions = [], selectProps, onPageLoaded,
}: {
  api?: AdminApi;
  organizations?: OrganizationSummary[];
  value: string;
  onChange: (id: string, organization?: OrganizationSummary) => void;
  label: string;
  fixedOptions?: { value: string; label: string }[];
  selectProps?: Omit<FormSelectProps, "onChange" | "value" | "children" | "ref">;
  onPageLoaded?: (organizations: OrganizationSummary[]) => void;
}) {
  const selectedIds = value && !fixedOptions.some((option) => option.value === value) ? [value] : [];
  const directory = useOrganizationDirectory(api, organizations, selectedIds);
  useEffect(() => {
    if (typeof api?.listOrganizations === "function" && directory.items)
      onPageLoaded?.(directory.items);
  }, [api, directory.items, onPageLoaded]);
  const options = [...directory.selected, ...(directory.items ?? []).filter((org) => org.id !== value)];
  return <div className="sso-organization-picker sso-organization-single">
    <FormSelect {...selectProps} value={value} aria-label={label} aria-busy={!directory.items}
      onChange={(_event, id) => onChange(id, options.find((org) => org.id === id))}>
      <FormSelectOption value="" label="Select an organization" isDisabled />
      {fixedOptions.map((option) => <FormSelectOption key={option.value} {...option} />)}
      {options.map((org) => <FormSelectOption key={org.id} value={org.id} label={org.name} />)}
    </FormSelect>
    <TextInput aria-label={`Search organizations for ${label.toLowerCase()}`}
      value={directory.search} placeholder="Search by organization name or alias"
      onChange={(_event, search) => directory.searchFor(search)} />
    {directory.error && <Alert variant="danger" isInline title={directory.error} />}
    {!directory.items && !directory.error && <Spinner size="sm" aria-label="Loading available organizations" />}
    {directory.items?.length === 0 && <p>No organizations found.</p>}
    {(directory.page > 0 || directory.hasNext) && <DirectoryPaging directory={directory} />}
  </div>;
}
