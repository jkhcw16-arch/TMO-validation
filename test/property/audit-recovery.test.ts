import { describe, it, expect } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { pathToFileURL } from "node:url";

const moduleUrl = pathToFileURL(join(process.cwd(),"dist-lib/validation/sqlite-checkpoint.js")).href;
const head = "a".repeat(64);
function run(path: string, code: string) {
  return spawnSync(process.execPath, ["--input-type=module","-e",
    `import { SqliteCheckpointStore } from ${JSON.stringify(moduleUrl)};
     const path = process.argv[1];
     const head = ${JSON.stringify(head)};
     ${code}`,path], {encoding:"utf8",timeout:10000});
}
describe("independent checkpoint recovery", () => {
  it("recovers a committed checkpoint after abrupt process exit", () => {
    const dir = mkdtempSync(join(tmpdir(),"audit-recovery-"));
    try {
      const path = join(dir,"audit.db");
      const writer = run(path,`const s = new SqliteCheckpointStore(path);
        if (!await s.compareAndSet("demo",null,{length:1,head})) process.exit(2);
        process.exit(0);`);
      expect(writer.status,writer.stderr).toBe(0);
      const reader = run(path,`const s = new SqliteCheckpointStore(path);
        const c = await s.read("demo");
        if (c?.length !== 1 || c.head !== head) process.exit(3);
        if (await s.compareAndSet("demo",null,{length:1,head})) process.exit(4);
        s.close();`);
      expect(reader.status,reader.stderr).toBe(0);
    } finally { rmSync(dir,{recursive:true,force:true}); }
  });
  it("rolls back an interrupted uncommitted SQLite transaction", () => {
    const dir = mkdtempSync(join(tmpdir(),"audit-recovery-"));
    try {
      const path = join(dir,"audit.db");
      const writer = run(path,`const s = new SqliteCheckpointStore(path);
        if (!await s.compareAndSet("demo",null,{length:1,head})) process.exit(2);
        s.close();
        const { DatabaseSync } = await import("node:sqlite");
        const db = new DatabaseSync(path);
        db.exec("BEGIN IMMEDIATE; UPDATE checkpoints SET length=2");
        process.kill(process.pid,"SIGKILL");`);
      expect(writer.signal,writer.stderr).toBe("SIGKILL");
      const reader = run(path,`const s = new SqliteCheckpointStore(path);
        const c = await s.read("demo");
        if (c?.length !== 1 || c.head !== head) process.exit(3);
        if (!await s.compareAndSet("demo",c,{length:2,head:"b".repeat(64)})) process.exit(4);
        s.close();`);
      expect(reader.status,reader.stderr).toBe(0);
    } finally { rmSync(dir,{recursive:true,force:true}); }
  });
});
