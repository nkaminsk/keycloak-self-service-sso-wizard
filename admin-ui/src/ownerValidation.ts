import { useId, useState } from "react";

export type FieldErrors = Record<string, string | undefined>;
export function useOwnerValidation(errors: FieldErrors) {
  const [attempted, setAttempted] = useState(false);
  const summaryId = useId();
  const visible = attempted ? errors : {};
  return {
    errors: visible, summaryId,
    reset: () => setAttempted(false),
    validate: () => {
      setAttempted(true);
      const valid = !Object.values(errors).some(Boolean);
      if (!valid) window.setTimeout(() => document.getElementById(summaryId)?.focus(), 0);
      return valid;
    },
    props: (id: string, hint?: string) => ({ id, "aria-invalid": !!visible[id], "aria-describedby": [hint, visible[id] ? `${id}-error` : undefined].filter(Boolean).join(" ") || undefined }),
  };
}
export const hasControlCharacters = (value: string) => [...value].some(character => { const code = character.charCodeAt(0); return code <= 31 || code >= 127 && code <= 159; });

// Match SetupPolicy.plain; claim URIs and SAML friendly names are intentionally accepted.
export const plainText = (value: string, max: number) => !!value.trim() && value.length <= max && !hasControlCharacters(value) && !/[<>\u2028\u2029]/u.test(value);
// Java URI requires an ASCII DNS/IP authority and well-formed escapes; URL() alone is more permissive.
function javaUriCompatible(value: string, url: URL): boolean {
  const authority = value.match(/^[a-z][a-z0-9+.-]*:\/\/([^/]+)/i)?.[1];
  return !!authority && !authority.includes("@") && !authority.includes("%") && [...authority].every(character => character.charCodeAt(0) <= 127)
    && !/%(?![0-9a-f]{2})/i.test(value) && !/[<>"^`|{}]/.test(value)
    && (url.hostname.startsWith("[") || url.hostname.split(".").every(label => /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(label)));
}
export function completionUrlError(value: string, origins?: string[]): string | undefined {
  if (!value || value.length > 2048 || hasControlCharacters(value) || /[\s\\{}]/u.test(value) || /%(?:0[0-9a-f]|1[0-9a-f]|7f|5c)/i.test(value)) return "Enter an HTTPS URL without spaces, query parameters, fragments or credentials.";
  try {
    const url = new URL(value);
    if (!javaUriCompatible(value, url) || url.protocol !== "https:" || url.username || url.password || value.includes("?") || value.includes("#") || url.hostname.endsWith(".") || url.port === "0" || !/^https:\/\/[^/]+(?:\/.*)?$/i.test(value) || /(?:^|\/)(?:\.|\.\.)(?:\/|$)/.test(value.slice(value.indexOf("://") + 3))) return "Enter an HTTPS URL without query parameters, fragments, credentials or dot segments.";
    if (origins && !origins.some(origin => { try { return new URL(origin).origin === url.origin; } catch { return false; } })) return "URL must use a website configured for after-setup links in realm or instance settings.";
  } catch { return "Enter a complete HTTPS URL, for example https://app.example.com/help."; }
}
export function completionOriginsError(value: string): string | undefined {
  const origins = value.split(/[\r\n]+/).map(item => item.trim()).filter(Boolean);
  if (new Set(origins).size > 32) return "Enter at most 32 approved completion origins.";
  for (const origin of origins) {
    if (completionUrlError(origin) || new URL(origin).pathname !== "/") return "Each origin must be an HTTPS origin without a path, query or fragment, for example https://app.example.com.";
  }
}
export function webhookUrlError(value: string, origins: string[]): string | undefined {
  if (!value || value.length > 2048 || hasControlCharacters(value) || /[\s\\]/u.test(value)) return "Enter a complete webhook URL, for example https://hooks.example.com/events.";
  try {
    const url = new URL(value);
    if (!javaUriCompatible(value, url) || !["https:", "http:"].includes(url.protocol) || url.username || url.password || value.includes("?") || value.includes("#") || !/^https?:\/\/[^/]+\//i.test(value)) return "Enter an approved HTTP(S) URL with a path and without credentials, query parameters or fragments.";
    // HTTP is valid only when its origin is explicitly advertised by development server settings.
    const explicitPort = value.match(/^https?:\/\/[^/]*:(\d+)(?:\/|$)/i)?.[1];
    const origin = `${url.protocol}//${url.hostname}${explicitPort ? `:${Number(explicitPort)}` : ""}`;
    if (!origins.includes(origin)) return "Webhook URL must use one of the approved origins listed above.";
  } catch { return "Enter a complete webhook URL, for example https://hooks.example.com/events."; }
}
