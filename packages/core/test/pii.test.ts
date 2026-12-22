import { describe, expect, it } from "vitest";
import {
  classifyField,
  escalateSeverity,
  piiKinds,
  piiSeverity,
  scanJson,
  scanResponse,
  scanText,
} from "../src/analysis/pii.js";

describe("pii — field classifier", () => {
  it("flags the Fortify shape (email/phone/matric) with real JSON paths, never raw values", () => {
    const body = JSON.stringify({
      data: [
        {
          id: 1,
          user: {
            meta: {
              email: "jane.doe@example.com",
              phone: "+2348012345678",
              matric_number: "25/0407012",
            },
          },
        },
      ],
    });
    const hits = scanResponse(body, "application/json");
    const byKind = Object.fromEntries(hits.map((h) => [h.kind, h]));

    expect(piiKinds(hits).sort()).toEqual(["email", "matric", "phone"]);
    expect(byKind.email?.path).toBe("data[0].user.meta.email");
    expect(byKind.email?.signal).toBe("value+name"); // value AND key corroborate
    // The raw value never leaves the module.
    expect(JSON.stringify(hits)).not.toContain("jane.doe@example.com");
    expect(byKind.email?.sample).toContain("*");
  });

  it("uses the value signal even when the key is innocuous, and name signal when only the key matches", () => {
    // Value signal: a field called "note" that contains an email.
    const valueOnly = classifyField("note", "ping me at a@b.co", "note");
    // "ping me at a@b.co" is not a bare email token, so classifyField (whole-value)
    // should not match; scanText handles embedded values instead.
    expect(valueOnly.find((h) => h.kind === "email")).toBeUndefined();

    const bareValue = classifyField("note", "a@b.co", "note");
    expect(bareValue.find((h) => h.kind === "email")?.signal).toBe("value");

    // Name signal: a first_name key with a plain scalar, no value pattern.
    const nameOnly = classifyField("first_name", "Jane", "first_name");
    expect(nameOnly.find((h) => h.kind === "name")?.signal).toBe("name");

    // A field literally named "name" holding a boolean is not PII.
    expect(classifyField("full_name", true, "full_name")).toHaveLength(0);
  });

  it("detects credit cards by Luhn, not by digit count", () => {
    const valid = classifyField("payment", "4242 4242 4242 4242", "payment"); // Luhn-valid
    expect(valid.find((h) => h.kind === "credit-card")?.signal).toBe("value");

    const invalid = classifyField("payment", "1234 5678 9012 3456", "payment"); // fails Luhn
    expect(invalid.find((h) => h.kind === "credit-card")).toBeUndefined();

    // A 16-digit non-card id with a '+'-less value is not mistaken for a phone.
    const idish = classifyField("order_id", "9999999999999999", "order_id");
    expect(idish.find((h) => h.kind === "phone")).toBeUndefined();
  });

  it("treats a long opaque token as PII only when the key names it", () => {
    const keyed = classifyField("access_token", "abcDEF012345678901234567890", "access_token");
    expect(keyed.find((h) => h.kind === "token")).toBeDefined();

    // Same shape of string under an innocuous key is NOT flagged (would be noise).
    const unkeyed = classifyField("etag", "abcDEF012345678901234567890", "etag");
    expect(unkeyed.find((h) => h.kind === "token")).toBeUndefined();

    // A JWT is specific enough to flag on value alone (even inside a cookie).
    const jwt = scanText("Cookie: session=eyJhbGc.eyJzdWIi.c2lnbmF0dXJl; path=/");
    expect(jwt.find((h) => h.kind === "token")).toBeDefined();
  });

  it("does not mistake timestamps for IPv6 or DOB, and finds embedded values in free text", () => {
    // ISO timestamp under a non-dob key: no DOB value signal (DOB is key-gated).
    expect(classifyField("created_at", "2026-11-27T10:00:00Z", "created_at")).toHaveLength(0);
    // A clock value is not an IPv6 address.
    expect(classifyField("time", "12:34:56", "time")).toHaveLength(0);

    const html = "<p>Contact: owner@site.org or 8.8.8.8</p>";
    const kinds = piiKinds(scanText(html));
    expect(kinds).toContain("email");
    expect(kinds).toContain("ip");
  });

  it("severity is the most sensitive category present", () => {
    const low = scanJson({ first_name: "Jane" });
    expect(piiSeverity(low)).toBe("low");

    const medium = scanJson({ email: "a@b.co" });
    expect(piiSeverity(medium)).toBe("medium");

    const high = scanJson({ email: "a@b.co", payment: "4242424242424242" });
    expect(piiSeverity(high)).toBe("high"); // card outranks email
  });

  it("escalateSeverity bumps one level and caps at critical", () => {
    expect(escalateSeverity("low")).toBe("medium");
    expect(escalateSeverity("medium")).toBe("high");
    expect(escalateSeverity("high")).toBe("critical");
    expect(escalateSeverity("critical")).toBe("critical");
  });

  it("returns nothing for a clean response", () => {
    expect(
      scanResponse(JSON.stringify({ ok: true, count: 3, items: ["a", "b"] }), "application/json"),
    ).toEqual([]);
    expect(scanResponse("<html><body>welcome</body></html>", "text/html")).toEqual([]);
    expect(scanResponse("", "application/json")).toEqual([]);
  });
});
