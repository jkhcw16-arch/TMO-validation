import { describe, it, expect } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { SqliteCheckpointStore } from "../../src/validation/sqlite-checkpoint";
const first = { length: 1, head: "a".repeat(64) };
const second = { length: 2, head: "b".repeat(64) };
describe("SQLite checkpoint", () => {
  it("persists across close and reopen and rejects stale updates", async () => {
    const dir = mkdtempSync(join(tmpdir(),"checkpoint-"));
    try {
      const path = join(dir,"audit.db");
      const a = new SqliteCheckpointStore(path);
      try { expect(await a.compareAndSet("demo",null,first)).toBe(true); } finally { a.close(); }
      const b = new SqliteCheckpointStore(path);
      try {
        expect(await b.read("demo")).toEqual(first);
        expect(await b.compareAndSet("demo",null,second)).toBe(false);
        expect(await b.compareAndSet("demo",first,second)).toBe(true);
        expect(await b.compareAndSet("demo",first,second)).toBe(false);
        expect(await b.compareAndSet("demo",second,first)).toBe(false);
      } finally { b.close(); }
    } finally { rmSync(dir,{recursive:true,force:true}); }
  });
  it("allows only one competing connection to advance", async () => {
    const dir = mkdtempSync(join(tmpdir(),"checkpoint-"));
    const a = new SqliteCheckpointStore(join(dir,"audit.db"));
    const b = new SqliteCheckpointStore(join(dir,"audit.db"));
    try {
      expect(await a.compareAndSet("demo",null,first)).toBe(true);
      const results = await Promise.all([a.compareAndSet("demo",first,second),b.compareAndSet("demo",first,{length:2,head:"c".repeat(64)})]);
      expect(results.filter(Boolean)).toHaveLength(1);
      expect(await a.read("demo")).toEqual(await b.read("demo"));
    } finally { a.close(); b.close(); rmSync(dir,{recursive:true,force:true}); }
  });
});
