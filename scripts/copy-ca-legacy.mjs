import {copyFileSync,mkdirSync} from "node:fs";
const src=new URL("../src/profiles/ca/legacy/src/",import.meta.url);
const dst=new URL("../dist-lib/profiles/ca/legacy/src/",import.meta.url);
mkdirSync(dst,{recursive:true});
for(const file of ["validator.mjs","validator.d.mts"])copyFileSync(new URL(file,src),new URL(file,dst));
