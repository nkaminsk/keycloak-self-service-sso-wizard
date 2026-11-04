import { expect, it } from "vitest";
import { loadAllPages } from "./pagination";

it("deduplicates overlapping discovery pages while continuing to the last page", async () => {
  const results = await loadAllPages(async (first) => first === 0
    ? Array.from({ length: 100 }, (_, index) => ({ id: String(index) }))
    : first === 100 ? [{ id: "99" }, { id: "100" }] : []);
  expect(results).toHaveLength(101);
  expect(results.at(-1)?.id).toBe("100");
});

it("fails visibly when a server repeats a full page instead of looping forever", async () => {
  const repeated = Array.from({ length: 100 }, (_, index) => ({ id: String(index) }));
  await expect(loadAllPages(async () => repeated)).rejects.toThrow("Discovery did not advance");
});


it("deduplicates domain pages with their canonical keys while retaining the latest version", async () => {
  const results = await loadAllPages(async first => first === 0
    ? [{ domain: "EXAMPLE.COM.", version: 1 }, { domain: "other.example", version: 1 }]
    : [{ domain: "example.com", version: 2 }], () => true, 2, item => item.domain.toLowerCase().replace(/\.$/, ""));
  expect(results).toEqual([{ domain: "example.com", version: 2 }, { domain: "other.example", version: 1 }]);
});

it("does not request another page after cancellation while a page is pending", async () => {
  let current = true;
  const offsets: number[] = [];
  const results = await loadAllPages(async first => {
    offsets.push(first); current = false;
    return [{ id: "1" }, { id: "2" }];
  }, () => current, 2);
  expect(results).toEqual([]);
  expect(offsets).toEqual([0]);
});
