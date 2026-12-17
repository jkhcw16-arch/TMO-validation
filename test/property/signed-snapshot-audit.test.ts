
import { describe, expect, it } from "vitest";
import { generateKeyPairSync } from "node:crypto";

import {
  SIGNED_SNAPSHOT_SCHEMA,
  signSnapshot,
  restoreSignedSnapshot,
  verifySignedSnapshot
} from "../../src/validation/signed-snapshot-audit";

import {
  createImmutableSnapshot,
  verifyFrozenSnapshot
} from "../../src/validation/immutable-snapshot";

import {
  signAudit,
  verifyAudit
} from "../../src/validation/signed-audit";

const { privateKey, publicKey } =
  generateKeyPairSync("ed25519");

const unauthorized =
  generateKeyPairSync("ed25519");

function fixture() {
  return {
    id: "synthetic-001",
    status: "INDETERMINATE",
    observations: [
      { value: 42, verified: false }
    ],
    limitations: [
      "Independent verification unavailable"
    ]
  };
}

describe("signed snapshot audit integration", () => {
  it("creates an authenticated audit record", () => {
    const audit = signSnapshot(
      fixture(),
      privateKey
    );

    expect(verifyAudit(audit, publicKey))
      .toBe(true);

    expect(verifySignedSnapshot(audit, publicKey))
      .toBe(true);
  });

  it("restores original snapshot content", () => {
    const audit = signSnapshot(
      fixture(),
      privateKey
    );

    const restored = restoreSignedSnapshot(
      audit,
      publicKey
    );

    expect(restored?.value).toEqual(fixture());
  });

  it("preserves the original snapshot digest", () => {
    const original =
      createImmutableSnapshot(fixture());

    const audit = signSnapshot(
      fixture(),
      privateKey
    );

    const restored = restoreSignedSnapshot(
      audit,
      publicKey
    );

    expect(restored?.digest)
      .toBe(original.digest);
  });

  it("reconstructs recursively frozen content", () => {
    const audit = signSnapshot(
      fixture(),
      privateKey
    );

    const restored = restoreSignedSnapshot(
      audit,
      publicKey
    );

    expect(verifyFrozenSnapshot(restored))
      .toBe(true);
  });

  it("survives JSON serialization", () => {
    const audit = signSnapshot(
      fixture(),
      privateKey
    );

    const serialized =
      JSON.parse(JSON.stringify(audit));

    const restored = restoreSignedSnapshot(
      serialized,
      publicKey
    );

    expect(restored?.value).toEqual(fixture());
    expect(verifyFrozenSnapshot(restored))
      .toBe(true);
  });

  it("isolates subsequent input mutations", () => {
    const input = fixture();

    const audit = signSnapshot(
      input,
      privateKey
    );

    input.observations[0]!.value = 999;

    const restored = restoreSignedSnapshot(
      audit,
      publicKey
    );

    expect(restored?.value).toEqual(fixture());
  });

  it("rejects an unauthorized signing key", () => {
    const audit = signSnapshot(
      fixture(),
      unauthorized.privateKey
    );

    expect(restoreSignedSnapshot(audit, publicKey))
      .toBeNull();
  });

  it("rejects a modified payload", () => {
    const audit = signSnapshot(
      fixture(),
      privateKey
    );

    const modified = {
      ...audit,
      payload: audit.payload.replace(
        "INDETERMINATE",
        "VALID"
      )
    };

    expect(verifySignedSnapshot(modified, publicKey))
      .toBe(false);
  });

  it("rejects a modified audit digest", () => {
    const audit = signSnapshot(
      fixture(),
      privateKey
    );

    const modified = {
      ...audit,
      digest: "0".repeat(64)
    };

    expect(restoreSignedSnapshot(modified, publicKey))
      .toBeNull();
  });

  it("rejects a modified signature", () => {
    const audit = signSnapshot(
      fixture(),
      privateKey
    );

    const bytes = Buffer.from(
      audit.signature,
      "base64"
    );

    bytes[0] = bytes[0]! ^ 1;

    const modified = {
      ...audit,
      signature: bytes.toString("base64")
    };

    expect(verifySignedSnapshot(modified, publicKey))
      .toBe(false);
  });

  it("rejects an unsupported snapshot schema", () => {
    const audit = signAudit(
      {
        schema: "UNSUPPORTED_SCHEMA",
        snapshot: createImmutableSnapshot(fixture())
      },
      privateKey
    );

    expect(verifyAudit(audit, publicKey))
      .toBe(true);

    expect(restoreSignedSnapshot(audit, publicKey))
      .toBeNull();
  });

  it("rejects an invalid inner snapshot digest", () => {
    const snapshot =
      createImmutableSnapshot(fixture());

    const audit = signAudit(
      {
        schema: SIGNED_SNAPSHOT_SCHEMA,
        snapshot: {
          ...snapshot,
          digest: "0".repeat(64)
        }
      },
      privateKey
    );

    expect(verifyAudit(audit, publicKey))
      .toBe(true);

    expect(restoreSignedSnapshot(audit, publicKey))
      .toBeNull();
  });

  it("rejects missing snapshot content", () => {
    const audit = signAudit(
      {
        schema: SIGNED_SNAPSHOT_SCHEMA
      },
      privateKey
    );

    expect(restoreSignedSnapshot(audit, publicKey))
      .toBeNull();
  });

  it("rejects unexpected record properties", () => {
    const audit = signAudit(
      {
        schema: SIGNED_SNAPSHOT_SCHEMA,
        snapshot: createImmutableSnapshot(fixture()),
        unexpected: true
      },
      privateKey
    );

    expect(restoreSignedSnapshot(audit, publicKey))
      .toBeNull();
  });

  it("rejects unexpected audit envelope properties", () => {
    const audit = signSnapshot(
      fixture(),
      privateKey
    );

    expect(
      restoreSignedSnapshot(
        { ...audit, unexpected: true },
        publicKey
      )
    ).toBeNull();
  });

  it("rejects malformed audit inputs", () => {
    const inputs = [
      null,
      undefined,
      {},
      [],
      "",
      42,
      true
    ];

    for (const input of inputs) {
      expect(restoreSignedSnapshot(input, publicKey))
        .toBeNull();
    }
  });

  it("rejects a private verification key", () => {
    const audit = signSnapshot(
      fixture(),
      privateKey
    );

    expect(restoreSignedSnapshot(audit, privateKey))
      .toBeNull();
  });

  it("rejects unsupported signing algorithms", () => {
    const unsupported =
      generateKeyPairSync("ec", {
        namedCurve: "prime256v1"
      });

    expect(() =>
      signSnapshot(
        fixture(),
        unsupported.privateKey
      )
    ).toThrow();
  });

  it("preserves uncertainty and limitations", () => {
    const audit = signSnapshot(
      fixture(),
      privateKey
    );

    const restored = restoreSignedSnapshot(
      audit,
      publicKey
    );

    expect(restored?.value).toMatchObject({
      status: "INDETERMINATE",
      limitations: [
        "Independent verification unavailable"
      ]
    });
  });

  it("produces deterministic signed records", () => {
    const first = signSnapshot(
      fixture(),
      privateKey
    );

    const second = signSnapshot(
      fixture(),
      privateKey
    );

    expect(first).toEqual(second);
  });
});
