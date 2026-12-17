
import { describe, expect, it } from "vitest";

import {
  generateKeyPairSync,
  sign,
  verify
} from "node:crypto";

import {
  createImmutableSnapshot,
  verifyImmutableSnapshot,
  verifyFrozenSnapshot
} from "../../src/validation/immutable-snapshot";

import {
  canonicalize
} from "../../src/validation/canonical";

const { privateKey, publicKey } =
  generateKeyPairSync("ed25519");

function createFixture() {
  return {
    schema: "TMO_SNAPSHOT_TEST_V1",
    id: "synthetic-001",
    status: "INDETERMINATE",
    assertions: [
      {
        id: "assertion-001",
        statement: "Synthetic observation",
        confidence: "UNDETERMINED"
      }
    ],
    limitations: [
      "Independent verification unavailable"
    ]
  };
}

function encode(value: unknown): Buffer {
  return Buffer.from(canonicalize(value), "utf8");
}

describe("authenticated snapshot round trip", () => {
  it("creates a valid immutable snapshot", () => {
    const snapshot =
      createImmutableSnapshot(createFixture());

    expect(
      verifyImmutableSnapshot(snapshot)
    ).toBe(true);

    expect(
      verifyFrozenSnapshot(snapshot)
    ).toBe(true);
  });

  it("produces deterministic snapshot digests", () => {
    const first =
      createImmutableSnapshot(createFixture());

    const second =
      createImmutableSnapshot(createFixture());

    expect(first.digest).toBe(second.digest);
  });

  it("signs and verifies canonical snapshot data", () => {
    const snapshot =
      createImmutableSnapshot(createFixture());

    const signature = sign(
      null,
      encode(snapshot),
      privateKey
    );

    expect(
      verify(
        null,
        encode(snapshot),
        publicKey,
        signature
      )
    ).toBe(true);
  });

  it("preserves integrity after serialization", () => {
    const snapshot =
      createImmutableSnapshot(createFixture());

    const signature = sign(
      null,
      encode(snapshot),
      privateKey
    );

    const restored =
      JSON.parse(JSON.stringify(snapshot));

    expect(
      verifyImmutableSnapshot(restored)
    ).toBe(true);

    expect(
      verify(
        null,
        encode(restored),
        publicKey,
        signature
      )
    ).toBe(true);
  });

  it("reconstructs a frozen snapshot", () => {
    const original =
      createImmutableSnapshot(createFixture());

    const restored =
      JSON.parse(JSON.stringify(original));

    const reconstructed =
      createImmutableSnapshot(restored.value);

    expect(reconstructed.digest)
      .toBe(original.digest);

    expect(
      verifyFrozenSnapshot(reconstructed)
    ).toBe(true);
  });

  it("detects modified snapshot content", () => {
    const original =
      createImmutableSnapshot(createFixture());

    const signature = sign(
      null,
      encode(original),
      privateKey
    );

    const modified =
      JSON.parse(JSON.stringify(original));

    modified.value.status = "VALID";

    expect(
      verifyImmutableSnapshot(modified)
    ).toBe(false);

    expect(
      verify(
        null,
        encode(modified),
        publicKey,
        signature
      )
    ).toBe(false);
  });

  it("rejects tampering with a recomputed digest", () => {
    const original =
      createImmutableSnapshot(createFixture());

    const signature = sign(
      null,
      encode(original),
      privateKey
    );

    const modified = createImmutableSnapshot({
      ...createFixture(),
      status: "VALID"
    });

    expect(
      verifyImmutableSnapshot(modified)
    ).toBe(true);

    expect(
      verify(
        null,
        encode(modified),
        publicKey,
        signature
      )
    ).toBe(false);
  });

  it("rejects an unauthorized signing key", () => {
    const unauthorized =
      generateKeyPairSync("ed25519");

    const snapshot =
      createImmutableSnapshot(createFixture());

    const signature = sign(
      null,
      encode(snapshot),
      unauthorized.privateKey
    );

    expect(
      verify(
        null,
        encode(snapshot),
        publicKey,
        signature
      )
    ).toBe(false);
  });

  it("rejects a modified signature", () => {
    const snapshot =
      createImmutableSnapshot(createFixture());

    const signature = sign(
      null,
      encode(snapshot),
      privateKey
    );

    const modified = Buffer.from(signature);

    modified[0] = modified[0]! ^ 1;

    expect(
      verify(
        null,
        encode(snapshot),
        publicKey,
        modified
      )
    ).toBe(false);
  });

  it("preserves uncertainty and limitations", () => {
    const fixture = createFixture();

    const snapshot =
      createImmutableSnapshot(fixture);

    const restored =
      JSON.parse(JSON.stringify(snapshot));

    expect(restored.value.status)
      .toBe("INDETERMINATE");

    expect(restored.value.assertions[0].confidence)
      .toBe("UNDETERMINED");

    expect(restored.value.limitations)
      .toEqual(fixture.limitations);
  });
});
