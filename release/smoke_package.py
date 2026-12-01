"""Install the built wheel away from source and verify CLI entry points."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import venv

def main():
    wheel=next(Path("dist").resolve().glob("*.whl"))
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        venv.EnvBuilder(with_pip=True).create(root/"venv")
        scripts=root/"venv"/("Scripts" if os.name=="nt" else "bin")
        python=scripts/("python.exe" if os.name=="nt" else "python")
        subprocess.run([str(python),"-m","pip","install",str(wheel)+"[attestation]"],cwd=root,check=True)
        for command in ("pulse-desktop","pulse-record","pulse-dataset","pulse-model",
                        "pulse-evaluate","pulse-beta","pulse-server","pulse-pilot","pulse-dashboard"):
            executable=scripts/(command+(".exe" if os.name=="nt" else ""))
            subprocess.run([str(executable),"--help"],cwd=root,check=True,timeout=20)
        subprocess.run([str(python),"-m","pulse.session_attestation"],cwd=root,check=True)
    print("Installed candidate wheel smoke checks passed.")

if __name__=="__main__":
    main()
