import { DatabaseSync } from "node:sqlite";
import type { AuditCheckpoint, CheckpointStore } from "./audit-checkpoint.js";

export class SqliteCheckpointStore implements CheckpointStore {
  private readonly db: DatabaseSync;
  constructor(path: string) {
    this.db = new DatabaseSync(path);
    this.db.exec("PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS checkpoints (chain_id TEXT PRIMARY KEY, length INTEGER NOT NULL CHECK(length > 0), head TEXT NOT NULL)");
  }
  async read(chainId: string): Promise<AuditCheckpoint | null> {
    const row = this.db.prepare("SELECT length, head FROM checkpoints WHERE chain_id=?").get(chainId);
    return row ? { length: Number(row.length), head: String(row.head) } : null;
  }
  async compareAndSet(chainId: string, expected: AuditCheckpoint | null, next: AuditCheckpoint): Promise<boolean> {
    if (!chainId || !Number.isSafeInteger(next.length) || next.length < 1 || !/^[a-f0-9]{64}$/.test(next.head)) return false;
    if (expected && next.length <= expected.length) return false;
    const result = expected === null
      ? this.db.prepare("INSERT INTO checkpoints(chain_id,length,head) VALUES(?,?,?) ON CONFLICT(chain_id) DO NOTHING").run(chainId,next.length,next.head)
      : this.db.prepare("UPDATE checkpoints SET length=?,head=? WHERE chain_id=? AND length=? AND head=?").run(next.length,next.head,chainId,expected.length,expected.head);
    return Number(result.changes) === 1;
  }
  close(): void { this.db.close(); }
}
