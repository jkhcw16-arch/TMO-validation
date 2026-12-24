import {it,expect} from "vitest";
import {spawnSync} from "node:child_process";
it("exposes the authoritative Core contract through supported package names without duplication",()=>{
 const r=spawnSync(process.execPath,["scripts/core-package-smoke.mjs"],{encoding:"utf8",timeout:10000});
 expect(r.status,r.stderr).toBe(0);
 expect(r.stdout).toContain("Core 1.0.0 direct package interface");
});
