import gzip, hashlib, io, json, pathlib, subprocess, sys, tarfile, zipfile

def digest(b): return hashlib.sha256(b).hexdigest()

if sys.argv[1] == "--finalize":
    out=pathlib.Path(sys.argv[2]).resolve()
    provenance=out/"provenance.json"
    data=json.loads(provenance.read_bytes())
    sums=out/"SHA256SUMS.txt"
    for row in sums.read_text().splitlines():
        expected, name=row.split("  ",1)
        if digest((out/name).read_bytes()) != expected: raise SystemExit("source checksum mismatch: "+name)
    tgz,=out.glob("*.tgz")
    data["runtime"]={"file":tgz.name,"sha256":digest(tgz.read_bytes()),"node":subprocess.check_output(["node","-v"],text=True).strip(),"npm":subprocess.check_output(["npm","-v"],text=True).strip()}
    provenance.write_text(json.dumps(data,sort_keys=True,indent=2)+"\n")
    artifacts=sorted([*out.glob("*.tar.gz"),*out.glob("*.zip"),tgz,provenance])
    sums.write_text("".join(digest(f.read_bytes())+"  "+f.name+"\n" for f in artifacts))
    raise SystemExit(0)
def git(*args):
    return subprocess.check_output(["git", *args])
ref=sys.argv[1]
out=pathlib.Path(sys.argv[2]).resolve()
out.mkdir(parents=True,exist_ok=True)
commit=git("rev-parse",ref+"^{commit}").decode().strip()
paths=json.loads(git("show",commit+":release/inventory.json"))
if paths!=sorted(set(paths)): raise SystemExit("invalid inventory")
files={}
modes={}
for p in paths:
    if pathlib.PurePosixPath(p).is_absolute() or ".." in pathlib.PurePosixPath(p).parts: raise SystemExit("unsafe path")
    row=git("ls-tree",commit,"--",p).decode().strip()
    if not row.startswith(("100644 blob ","100755 blob ")): raise SystemExit("not a regular tracked file: "+p)
    files[p]=git("show",commit+":"+p)
    modes[p]=int(row.split()[0],8)&0o777
manifest=json.loads(files["package.json"])
if manifest["private"] is not True or "publishConfig" in manifest: raise SystemExit("publication restriction missing")
prefix="tmo-validation-"+manifest["version"]
with (out/(prefix+".tar.gz")).open("wb") as f:
    with gzip.GzipFile(filename="",fileobj=f,mode="wb",mtime=0) as g:
        with tarfile.open(fileobj=g,mode="w",format=tarfile.USTAR_FORMAT) as t:
            for p,b in files.items():
                i=tarfile.TarInfo(p); i.size=len(b); i.mode=modes[p]
                t.addfile(i,io.BytesIO(b))
with zipfile.ZipFile(out/(prefix+".zip"),"w",compression=zipfile.ZIP_DEFLATED) as z:
    for p,b in files.items():
        i=zipfile.ZipInfo(p); i.create_system=3; i.external_attr=(0o100000|modes[p])<<16
        z.writestr(i,b,compress_type=zipfile.ZIP_DEFLATED)
(out/"provenance.json").write_text(json.dumps({"commit":commit,"tree":git("rev-parse",commit+"^{tree}").decode().strip(),"signed":False,"files":{p:digest(b) for p,b in files.items()}},sort_keys=True,indent=2)+"\n")
(out/"SHA256SUMS.txt").write_text("".join(digest((out/n).read_bytes())+"  "+n+"\n" for n in [prefix+".tar.gz",prefix+".zip","provenance.json"]))
