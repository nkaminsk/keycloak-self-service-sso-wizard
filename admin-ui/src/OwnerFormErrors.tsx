import type { FieldErrors, useOwnerValidation } from "./ownerValidation";

export function OwnerErrorSummary({ validation }: { validation: ReturnType<typeof useOwnerValidation> }) {
  const entries = Object.entries(validation.errors).filter((entry): entry is [string, string] => !!entry[1]);
  return entries.length ? <div className="sso-error-summary" role="alert" aria-label="Correct the highlighted fields" tabIndex={-1} id={validation.summaryId}><strong>Correct the highlighted fields</strong><ul>{entries.map(([id, message]) => <li key={id}><a href={`#${id}`} onClick={event => { event.preventDefault(); const field = document.getElementById(id); const disclosure = field?.closest("details"); if (disclosure) disclosure.open = true; field?.focus(); }}>{message}</a></li>)}</ul></div> : null;
}
export function OwnerFieldError({ id, errors }: { id: string; errors: FieldErrors }) {
  return errors[id] ? <p className="sso-field-error" id={`${id}-error`}>{errors[id]}</p> : null;
}

