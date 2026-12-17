
import { describe, it, expect } from "vitest";

import {
  createImmutableSnapshot,
  verifyImmutableSnapshot
} from "../../src/validation/immutable-snapshot";

import {
  digest
} from "../../src/validation/canonical";

describe("immutable canonical snapshots", () => {
  it("creates a valid snapshot", () => {
    const snapshot = createImmutableSnapshot({
      value: 42
    });

    expect(verifyImmutableSnapshot(snapshot))
      .toBe(true);
  });

  it("preserves the original digest", () => {
    const input = {
      b: 2,
      a: 1
    };

    const snapshot =
      createImmutableSnapshot(input);

    expect(snapshot.digest).toBe(digest(input));
  });

  it("freezes the snapshot envelope", () => {
    const snapshot =
      createImmutableSnapshot({ value: 1 });

    expect(Object.isFrozen(snapshot)).toBe(true);
  });

  it("freezes the root value", () => {
    const snapshot =
      createImmutableSnapshot({ value: 1 });

    expect(Object.isFrozen(snapshot.value))
      .toBe(true);
  });

  it("freezes nested objects and arrays", () => {
    const snapshot = createImmutableSnapshot({
      nested: {
        items: [{ value: 1 }]
      }
    });

    const value = snapshot.value as {
      nested: {
        items: { value: number }[];
      };
    };

    expect(Object.isFrozen(value.nested))
      .toBe(true);

    expect(Object.isFrozen(value.nested.items))
      .toBe(true);

    expect(Object.isFrozen(value.nested.items[0]))
      .toBe(true);
  });

  it("creates independent object references", () => {
    const input = {
      nested: { value: 1 }
    };

    const snapshot =
      createImmutableSnapshot(input);

    expect(snapshot.value).not.toBe(input);

    const value = snapshot.value as {
      nested: { value: number };
    };

    expect(value.nested).not.toBe(input.nested);
  });

  it("isolates subsequent source mutations", () => {
    const input = {
      nested: { value: 1 }
    };

    const snapshot =
      createImmutableSnapshot(input);

    input.nested.value = 99;

    expect(snapshot.value).toEqual({
      nested: { value: 1 }
    });

    expect(verifyImmutableSnapshot(snapshot))
      .toBe(true);
  });

  it("prevents nested property mutation", () => {
    const snapshot = createImmutableSnapshot({
      nested: { value: 1 }
    });

    const value = snapshot.value as {
      nested: { value: number };
    };

    expect(
      Reflect.set(value.nested, "value", 99)
    ).toBe(false);

    expect(value.nested.value).toBe(1);
  });

  it("prevents array mutation", () => {
    const snapshot =
      createImmutableSnapshot([1, 2, 3]);

    const value = snapshot.value as number[];

    expect(() => value.push(4)).toThrow();

    expect(value).toEqual([1, 2, 3]);
  });

  it("rejects a mismatched digest", () => {
    const snapshot =
      createImmutableSnapshot({ value: 1 });

    expect(
      verifyImmutableSnapshot({
        value: { value: 2 },
        digest: snapshot.digest
      })
    ).toBe(false);
  });

  it("rejects malformed digests", () => {
    expect(
      verifyImmutableSnapshot({
        value: 1,
        digest: "invalid"
      })
    ).toBe(false);
  });

  it("produces deterministic snapshots", () => {
    const first =
      createImmutableSnapshot({ a: 1, b: 2 });

    const second =
      createImmutableSnapshot({ b: 2, a: 1 });

    expect(first).toEqual(second);
  });

  it("rejects circular references", () => {
    const input: Record<string, unknown> = {};

    input.self = input;

    expect(() =>
      createImmutableSnapshot(input)
    ).toThrow();
  });

  it("rejects nonfinite numbers", () => {
    expect(() =>
      createImmutableSnapshot(Infinity)
    ).toThrow();
  });

  it("rejects undefined values", () => {
    expect(() =>
      createImmutableSnapshot({
        value: undefined
      })
    ).toThrow();
  });

  it("rejects sparse arrays", () => {
    expect(() =>
      createImmutableSnapshot(new Array(3))
    ).toThrow();
  });

  it("rejects accessor properties", () => {
    const input = {
      get value() {
        return 1;
      }
    };

    expect(() =>
      createImmutableSnapshot(input)
    ).toThrow();
  });

  it("preserves null values", () => {
    const snapshot =
      createImmutableSnapshot(null);

    expect(snapshot.value).toBeNull();

    expect(verifyImmutableSnapshot(snapshot))
      .toBe(true);
  });

  it("normalizes negative zero", () => {
    const snapshot =
      createImmutableSnapshot(-0);

    expect(snapshot.value).toBe(0);

    expect(snapshot.digest).toBe(digest(0));
  });

  it("preserves prototype-named data properties", () => {
    const input = JSON.parse(
      '{"__proto__":{"value":1}}'
    );

    const snapshot =
      createImmutableSnapshot(input);

    expect(
      Object.prototype.hasOwnProperty.call(
        snapshot.value,
        "__proto__"
      )
    ).toBe(true);

    expect(snapshot.digest).toBe(digest(input));
  });
});
