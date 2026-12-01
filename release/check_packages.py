"""Check candidate artifacts before private review; no publishing."""
from pathlib import Path
import tarfile
import zipfile

def check(names):
    assert not any(n.endswith((".pem",".jsonl",".db",".sqlite")) or
                   any(p in ("private","data","secrets") for p in n.split("/"))
                   for n in names), "Unexpected sensitive file"
    for module in ("sdk","pilot","verification_api","beta_validation"):
        assert any(n.endswith("/pulse/"+module+".py") or n=="pulse/"+module+".py"
                   for n in names), f"Missing {module}"

def main():
    wheels=list(Path("dist").glob("*.whl"))
    archives=list(Path("dist").glob("*.tar.gz"))
    assert len(wheels)==len(archives)==1
    with zipfile.ZipFile(wheels[0]) as z:
        check(z.namelist())
        meta=next(n for n in z.namelist() if n.endswith(".dist-info/METADATA"))
        assert b"Private :: Do Not Upload" in z.read(meta)
    with tarfile.open(archives[0]) as t:
        check(t.getnames())
    print("Private package contents checked.")

if __name__=="__main__":
    main()
