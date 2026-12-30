"""Optional explicit local tests in a constrained prebuilt Docker image."""
import shutil, subprocess
from .core import root_path

PRESETS={"python":["python","-m","pytest","-q"],"node":["npm","test","--","--runInBand"]}
def test_command(root,image,preset):
    root=root_path(root)
    if preset not in PRESETS: raise ValueError("Unknown test preset")
    if not image or image.startswith("-") or any(c.isspace() for c in image): raise ValueError("Invalid image")
    exe=shutil.which("docker")
    if not exe: raise RuntimeError("Docker not installed")
    if "," in str(root): raise ValueError("Project path cannot contain comma")
    return [exe,"run","--rm","--pull","never","--network","none","--read-only","--cap-drop","ALL","--security-opt","no-new-privileges","--user","65534:65534","--pids-limit","128","--memory","512m","--cpus","1","--tmpfs","/tmp:rw,nosuid,nodev,size=128m","--env","HOME=/tmp","--env","PYTHONDONTWRITEBYTECODE=1","--mount",f"type=bind,source={root},target=/app,readonly","--workdir","/app","--entrypoint",PRESETS[preset][0],image,*PRESETS[preset][1:]]
def run_tests(root,image,preset,timeout=180):
    cmd=test_command(root,image,preset)
    # Name permits cleanup after timeout, even if Docker client exits.
    import uuid
    name="vibeguard-test-"+uuid.uuid4().hex
    cmd[2:2]=["--name",name]
    try: return subprocess.run(cmd,timeout=timeout,check=False).returncode
    except subprocess.TimeoutExpired:
        subprocess.run([cmd[0],"rm","-f",name],timeout=20,check=False,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        return 124
