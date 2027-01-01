"""Isolated Linux ARM64 source-only native component qualification."""
import hashlib,importlib.util,json,os,platform,shutil,subprocess,sys
from pathlib import Path
from census_arm import census,native_header
ROOT=Path(__file__).resolve().parents[2]
PINS={
"blood/abi.blood":"18203edf0f628a8beeae689eb8ea9b0acff7e6abc4e3d3cc9abaca567b5ee8e1",
"blood/main.blood":"5612c9afd6e448b3677ff22340139c89b05d9737be840cea24fed743e92fd79c",
"blood/package.blood":"e834da04cfce9cf84e1018932839193d2bd42603db93d9f17d396271b4102364",
"blood/tests.blood":"8c1664beb72d2dcb86b2bd1fe95602a8af6f67da35e29b8c78ff41b508ebff32",
"blood/ci_release.py":"2e19f3d9a12bae994e8b2c953b74fb61ffd3f21ffcc1118c950a2b345643fd24",
"blood/portkit_consumer.cpp":"da076eac3983c9965e51e0e55dcdce3eb06752d018681d20bde93677ff154715",
"modules/02_arm64_recomp_rt/include/abi_mask.hpp":"cb850e211331e1bcdc50f9f4df629bc96018f404f7a22c9d350553f6601e6a03"}
def need(ok,why):
 if not ok:raise RuntimeError(why)
def sha(p):
 return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def run(argv,env,cwd,timeout=300):
 r=subprocess.run([str(x) for x in argv],env=env,cwd=cwd,capture_output=True,timeout=timeout)
 t=(r.stdout+r.stderr).decode("utf-8","replace");print(t,end="",flush=True);need(r.returncode==0,"command failed");return t
def elf(p,shared=False):
 p=Path(p);h=native_header(p.read_bytes()[:64],"linux-arm64");need(not shared or h["type"]==3,"not shared AArch64 ELF")
def main():
 need(platform.system()=="Linux" and platform.machine()=="aarch64" and os.environ.get("RUNNER_ARCH")=="ARM64","need native Linux ARM64 runner")
 elf(Path("/proc/self/exe"))
 arch,work=map(Path,sys.argv[1:3])
 profile=json.loads(Path(__file__).with_name("linux-profile.json").read_text())
 tc=work/"toolchain";census(arch,"linux-arm64",tc,profile)
 source=work/"source";source.mkdir()
 for path,h in PINS.items():
  p=ROOT/path;need(sha(p)==h,"source hash differs: "+path)
  if path.startswith("blood/"):shutil.copyfile(p,source/p.name)
  else:shutil.copyfile(p,source/"abi_mask.hpp")
 for n in ("home","tmp","cache"):(work/n).mkdir()
 cc=Path(os.environ["BLOOD_CC"]); need(cc.is_absolute(),"absolute clang path required")
 env={"HOME":str(work/"home"),"TMPDIR":str(work/"tmp"),"PATH":str(cc.parent)+":/usr/bin:/bin","BLOOD_TOOLCHAIN":"local","BLOOD_STD_STORE":str(tc/"std-store"),"BLOOD_CC":str(cc),"BLOOD_PKG_CACHE":str(work/"cache"),"BLOOD_OFFLINE":"1","BLOOD_NO_VERDICT_CACHE":"1","SOURCE_DATE_EPOCH":"0"}
 compiler=tc/"blood";elf(compiler);need(run([compiler,"--version"],env,source).strip()==profile["banner"],"compiler banner")
 run([compiler,"check","--offline"],env,source)
 for engine,mode in (("vm","--dev"),("native","--dev"),("native","--release")):
  t=run([compiler,"--frozen","test","--engine",engine,mode,"--offline"],env,source);need("picked=10 executed=10 passed=10 failed=0 skipped=0 refused=0" in t,"unexpected test census")
 smoke=source/"component-smoke";run([compiler,"--frozen","build","--emit","exe","--release","--offline","-o",smoke],env,source);elf(smoke);need(run([smoke],env,source).strip()=="Detached synthetic parity prototype.","smoke stdout")
 so=source/"component.so";run([compiler,"--frozen","build","--emit","cdylib","--emit-header",source/"component.h","--release","--offline","-o",so],env,source);elf(so,True)
 spec=importlib.util.spec_from_file_location("parity",source/"ci_release.py");m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
 need(m.native_check(source,"portkit_register",730)==730,"native scalar count")
 print("Python: 730 checked register calls",flush=True)
 consumer=source/"consumer";run(["c++","-std=c++17","-Wall","-Wextra","-Werror","-I",source,source/"portkit_consumer.cpp","-ldl","-o",consumer],env,source);elf(consumer)
 need(run([consumer,so],env,source).strip()=="C++17 consumer: 21450 checked register calls","C++ ABI receipt")
 print(json.dumps({"scope":"native Linux ARM64 synthetic arm64-portkit component only","host":platform.machine(),"compiler":profile["banner"],"store":profile["store_sha256"],"archive":profile["archive_sha256"],"suite_each":10,"scalar":730,"cpp":21450,"exe_sha256":sha(smoke),"library_sha256":sha(so),"header_sha256":sha(source/"component.h"),"consumer_sha256":sha(consumer),"release":False},sort_keys=True))
if __name__=="__main__":main()
