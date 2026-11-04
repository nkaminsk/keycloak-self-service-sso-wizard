/** Discovery arrays are pages of eligible, authorized results in stable server order. */
export function loadAllPages<T extends { id: string }>(
  fetchPage: (first: number, max: number) => Promise<T[]>,
  isCurrent?: () => boolean,
  max?: number,
): Promise<T[]>;
export function loadAllPages<T>(
  fetchPage: (first: number, max: number) => Promise<T[]>,
  isCurrent: () => boolean,
  max: number,
  key: (item: T) => string,
): Promise<T[]>;
export async function loadAllPages<T>(
  fetchPage: (first: number, max: number) => Promise<T[]>,
  isCurrent = () => true,
  max = 100,
  key: (item: T) => string = item => (item as T & { id: string }).id,
): Promise<T[]> {
  const results = new Map<string, T>();
  for (let first = 0; isCurrent(); first += max) {
    const page = await fetchPage(first, max);
    if (!isCurrent()) return [];
    const previousSize = results.size;
    for (const item of page) results.set(key(item), item);
    if (page.length < max) return [...results.values()];
    if (results.size === previousSize) throw new Error("Discovery did not advance. Refresh and try again.");
  }
  return [];
}
