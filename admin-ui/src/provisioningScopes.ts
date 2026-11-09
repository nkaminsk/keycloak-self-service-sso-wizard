/** Auth0-style SCIM token permissions: an operation on users or groups. */
export const SCOPE_OPERATIONS = [
  { verb: "get", label: "Read" },
  { verb: "post", label: "Create" },
  { verb: "put", label: "Replace" },
  { verb: "patch", label: "Update" },
  { verb: "delete", label: "Delete" },
] as const;

export const DEFAULT_PROVISIONING_SCOPES = SCOPE_OPERATIONS.map(({ verb }) => `${verb}:users`);

export const hasUserScope = (scopes: string[]) => scopes.some((scope) => scope.endsWith(":users"));
