export const oidcSourceHelp = "Enter a URI claim such as https://claims.example/user/email exactly as published. For nested JSON use profile.email. Use profile\\.email for a single key named profile.email.";

export function validMappingSource(protocol: "oidc" | "saml", name: string): boolean {
  if (!name.trim() || name.length > 256 || /[\p{Cc}<>\u2028\u2029${}|]/u.test(name)) return false;
  const path = protocol === "oidc" && !/^[a-z][a-z0-9+.-]*:/i.test(name);
  return !(path ? name.replaceAll("\\.", "") : name).includes("\\");
}
