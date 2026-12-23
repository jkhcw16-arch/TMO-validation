import gzip, hashlib, io, json, pathlib, subprocess, sys, tarfile, zipfile
def git(*args):
    return subprocess.check_output(["git", *args])
ref=sys.argv[1]
out=pathlib.Path(sys.argv[2]).resolve()
out.mkdir(parents=True,exist_ok=True)
commit=git("rev-parse",ref+"^{commit}").decode().strip()
paths=json.loads(git("show",commit+":release/inventory.json"))
if paths!=sorted(set(paths)): raise SystemExit("invalid inventory")
files={}
for p in paths:
    if pathlib.PurePosixPath(p).is_absolute() or ".." in pathlib.PurePosixPath(p).parts: raise SystemExit("unsafe path")
    row=git("ls-tree",commit,"--",p).decode().strip()
    if not row.startswith(("100644 blob ","100755 blob ")): raise SystemExit("not a regular tracked file: "+p)
    files[p]=git("show",commit+":"+p)
manifest=json.loads(files["package.json"])
if manifest["private"] is not True or "publishConfig" in manifest: raise SystemExit("publication restriction missing")
prefix="tmo-validation-"+manifest["version"]
with (out/(prefix+".tar.gz")).open("wb") as f:
    with gzip.GzipFile(filename="",fileobj=f,mode="wb",mtime=0) as g:
        with tarfile.open(fileobj=g,mode="w",format=tarfile.USTAR_FORMAT) as t:
            for p,b in files.items():
                i=tarfile.TarInfo(p); i.size=len(b); i.mode=0o755 if p.endswith(".sh") else 0o644
                t.addfile(i,io.BytesIO(b))
with zipfile.ZipFile(out/(prefix+".zip"),"w",compression=zipfile.ZIP_DEFLATED) as z:
    for p,b in files.items():
        i=zipfile.ZipInfo(p); i.create_system=3; i.external_attr=(0o100755 if p.endswith(".sh") else 0o100644)<<16
        z.writestr(i,b,compress_type=zipfile.ZIP_DEFLATED)
def digest(b): return hashlib.sha256(b).hexdigest()
(out/"provenance.json").write_text(json.dumps({"commit":commit,"tree":git("rev-parse",commit+"^{tree}").decode().strip(),"signed":False,"files":{p:digest(b) for p,b in files.items()}},sort_keys=True,indent=2)+"\n")
(out/"SHA256SUMS.txt").write_text("".join(digest((out/n).read_bytes())+"  "+n+"\n" for n in [prefix+".tar.gz",prefix+".zip","provenance.json"]))
