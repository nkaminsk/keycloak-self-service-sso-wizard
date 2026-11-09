const VERBS: [string, string][] = [["get", "read"], ["post", "create"], ["put", "replace"], ["patch", "update"], ["delete", "delete"]];

function list(words: string[]) {
  return words.length < 2 ? words.join("") : `${words.slice(0, -1).join(", ")} and ${words[words.length - 1]}`;
}

/** "This token may read and update users, and read groups." */
export function describeScopes(scopes: string[]) {
  const parts = (["users", "groups"] as const).flatMap((kind) => {
    const verbs = VERBS.filter(([verb]) => scopes.includes(`${verb}:${kind}`)).map(([, word]) => word);
    return verbs.length ? [`${list(verbs)} ${kind}`] : [];
  });
  return parts.length ? `This token may ${parts.join(", and ")}.` : "";
}
