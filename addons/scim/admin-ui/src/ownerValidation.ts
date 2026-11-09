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
