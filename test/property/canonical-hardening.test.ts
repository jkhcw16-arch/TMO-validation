import { describe, it, expect } from "vitest";
import { canonicalize, digest } from "../../src/validation/canonical";

describe("canonical serialization hardening", () => {
  it("normalizes key order", () => expect(canonicalize({b:2,a:1})).toBe('{"a":1,"b":2}'));
  it("produces deterministic digests", () => expect(digest({b:2,a:1})).toBe(digest({a:1,b:2})));
  it("distinguishes changed values", () => expect(digest({a:1})).not.toBe(digest({a:2})));
  it("normalizes negative zero", () => expect(canonicalize(-0)).toBe("0"));
  it.each([NaN, Infinity, -Infinity])("rejects nonfinite number %s", n => expect(() => canonicalize(n)).toThrow());
  it("rejects circular objects", () => { const a: Record<string,unknown> = {}; a.self=a; expect(() => canonicalize(a)).toThrow(); });
  it("rejects circular arrays", () => { const a: unknown[]=[]; a.push(a); expect(() => canonicalize(a)).toThrow(); });
  it("allows shared acyclic references", () => { const a={x:1}; expect(canonicalize([a,a])).toBe('[{"x":1},{"x":1}]'); });
  it("rejects sparse arrays", () => expect(() => canonicalize(new Array(2))).toThrow());
  it("rejects extra array properties", () => expect(() => canonicalize(Object.assign([1],{extra:2}))).toThrow());
  it("rejects accessors without invoking them", () => { let called=false; const a={get x(){called=true;return 1;}}; expect(() => canonicalize(a)).toThrow(); expect(called).toBe(false); });
  it("rejects hidden properties", () => expect(() => canonicalize(Object.defineProperty({}, "x", {value:1}))).toThrow());
  it("rejects symbol keys", () => expect(() => canonicalize({[Symbol("x")]:1})).toThrow());
  it("rejects nonplain objects", () => expect(() => canonicalize(new Date(0))).toThrow());
  it("accepts null prototype", () => expect(canonicalize(Object.assign(Object.create(null),{x:1}))).toBe('{"x":1}'));
  it("preserves own prototype-named key", () => expect(canonicalize(JSON.parse('{"__proto__":{"x":1}}'))).toBe('{"__proto__":{"x":1}}'));
  it("rejects undefined values", () => expect(() => canonicalize({x:undefined})).toThrow());
  it("rejects bigint values", () => expect(() => canonicalize(BigInt(1))).toThrow());
});
