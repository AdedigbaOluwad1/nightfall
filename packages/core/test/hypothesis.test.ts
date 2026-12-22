import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { advisoriesToCandidates } from "../src/hypothesis/tavilyClient.js";

describe("advisoriesToCandidates — version-pinned advisory hypotheses", () => {
  const saved = process.env.NF_MODEL_CUTOFF;
  beforeEach(() => {
    process.env.NF_MODEL_CUTOFF = "2024-06";
  });
  afterEach(() => {
    if (saved === undefined) delete process.env.NF_MODEL_CUTOFF;
    else process.env.NF_MODEL_CUTOFF = saved;
  });

  it("turns each advisory into a candidate carrying its CVE, source URL and freshness", () => {
    const candidates = advisoriesToCandidates([
      {
        cve: "CVE-2025-1234",
        url: "https://example.test/advisory/1234",
        title: "sanitize-html rawtext mutation XSS",
        publishedDate: "2025-11-01",
      },
      {
        cve: "CVE-2023-9999",
        url: "https://example.test/advisory/9999",
        title: "older issue",
      },
    ]);

    expect(candidates).toHaveLength(2);
    const [fresh, old] = candidates;
    expect(fresh?.cve).toBe("CVE-2025-1234");
    expect(fresh?.sourceUrl).toBe("https://example.test/advisory/1234");
    expect(fresh?.technique).toContain("sanitize-html");
    expect(fresh?.freshAfterCutoff).toBe(true); // 2025 > 2024 cutoff
    expect(old?.freshAfterCutoff).toBe(false); // 2023 < cutoff
  });

  it("maps an empty advisory list to no candidates", () => {
    expect(advisoriesToCandidates([])).toEqual([]);
  });
});
