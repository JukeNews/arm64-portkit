"""Native Linux x86_64 proof of unchanged synthetic Portkit unsigned/bool scalar ABI."""
import ctypes,hashlib,json,os,platform,re,shutil,subprocess,sys
from pathlib import Path
from census_x64 import census,native_header
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
PARENT="a70caee847da4e29f7d0c71c65ee1a46e9c99d07"
FIXTURE="a76f497f1016a49bcf3b60b63d4b799ded360f9c"
PINS={
 "blood/abi.blood": "18203edf0f628a8beeae689eb8ea9b0acff7e6abc4e3d3cc9abaca567b5ee8e1",
 "blood/main.blood": "5612c9afd6e448b3677ff22340139c89b05d9737be840cea24fed743e92fd79c",
 "blood/package.blood": "e834da04cfce9cf84e1018932839193d2bd42603db93d9f17d396271b4102364",
 "blood/tests.blood": "8c1664beb72d2dcb86b2bd1fe95602a8af6f67da35e29b8c78ff41b508ebff32",
 "blood/ci_release.py": "2e19f3d9a12bae994e8b2c953b74fb61ffd3f21ffcc1118c950a2b345643fd24",
 "blood/portkit_consumer.cpp": "da076eac3983c9965e51e0e55dcdce3eb06752d018681d20bde93677ff154715",
 "modules/02_arm64_recomp_rt/include/abi_mask.hpp": "cb850e211331e1bcdc50f9f4df629bc96018f404f7a22c9d350553f6601e6a03",
 "LICENSE": "78fefd8c43863fbf2f9e37f40c163fe71b9c03beea7d7868e9b54700f6e1a3e4",
 "blood/LICENSE": "78fefd8c43863fbf2f9e37f40c163fe71b9c03beea7d7868e9b54700f6e1a3e4",
 "blood/linuxx64030/census_x64.py": "eac18d0f371f056b3527a50dbaa3baa5c2970d721563c855baf8035536e7480c",
 "blood/linuxx64030/linux-profile.json": "5ea738d537bf912708c16ca3cb4d9a34e9c552765e3290456a646b22e790e5c9"
}
VECTOR_SHA="c0cbef22990e1055d8b884977449a549f1d31078e234db504f304a7eac905d36"
HEADER_SHA="b84d6beb984ca4473ea7ac370a0da93bb1b2893b700b559b4f5e532136eb62da"
BITS={"bool":1,"u8":8,"u16":16,"u32":32,"u64":64}
def need(ok,why):
 if not ok:raise RuntimeError(why)
def sha(p):
 with Path(p).open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def digest(rows):
 return hashlib.sha256(json.dumps(rows,separators=(",",":")).encode("ascii")).hexdigest()
def check_pins():
 for n,h in PINS.items():
  p=ROOT/n;need(p.is_file() and not p.is_symlink() and sha(p)==h,"source changed: "+n)
def run(argv,env,cwd,timeout=300):
 r=subprocess.run([str(x) for x in argv],env=env,cwd=cwd,capture_output=True,timeout=timeout)
 t=(r.stdout+r.stderr).decode("utf8","strict");print(t,end="",flush=True);need(r.returncode==0,"command failed")
 return t
def elf(p,shared=False):
 with Path(p).open("rb") as f:h=native_header(f.read(64),"linux-x64")
 need(h["machine"]==62 and (not shared or h["type"]==3),"wrong ELF architecture or role")
def vectors(path):
 raw=Path(path).read_text()
 rows=[(a,int(b),int(c)) for a,b,c in re.findall(r"^\s*assert portkit_register\.abi\.narrow_(bool|u8|u16|u32|u64)\((\d+)u64\) == (\d+)u64\s*$",raw,re.M)]
 need(len(rows)==len({(a,b) for a,b,c in rows})==730,"vector identity/census")
 need(all(sum(a==kind for a,b,c in rows)==146 for kind in BITS),"per-symbol census")
 need(all(0<=b<1<<64 and c==b&((1<<BITS[a])-1) for a,b,c in rows),"independent unsigned mask oracle discrepancy")
 need(digest(rows)==VECTOR_SHA,"sealed vector digest mismatch")
 return rows
def validate(value,want,t1,t2):
 need(type(value) is int and value==want and type(t1) is int and type(t2) is int and t1==t2==0,"native scalar result/trap mismatch")
class DlInfo(ctypes.Structure):
 _fields_=[("dli_fname",ctypes.c_char_p),("dli_fbase",ctypes.c_void_p),("dli_sname",ctypes.c_char_p),("dli_saddr",ctypes.c_void_p)]
def main():
 need(platform.system()=="Linux" and platform.machine()=="x86_64" and os.uname().machine=="x86_64" and os.environ.get("RUNNER_ARCH")=="X64","native Linux x86_64 required")
 caller=Path("/proc/self/exe");elf(caller);caller_sha=sha(caller)
 archive,work=map(lambda p:Path(p).resolve(),sys.argv[1:3]);need(work.is_dir() and not work.is_relative_to(ROOT),"scratch overlaps checkout")
 check_pins();rows=vectors(ROOT/"blood/tests.blood")
 for args in [(1,0,0,0),(False,0,0,0),(0,0,1,0),(0,0,0,1)]:
  try:validate(*args)
  except RuntimeError:pass
  else:raise RuntimeError("negative receipt accepted")
 profile=json.loads((HERE/"linux-profile.json").read_text());tc=work/"toolchain";census(archive,"linux-x64",tc,profile)
 for name in ("blood","blood-dev"):elf(tc/name)
 src=work/"source";src.mkdir();files=("package.blood","main.blood","abi.blood","tests.blood","ci_release.py","portkit_consumer.cpp")
 for name in files:shutil.copyfile(ROOT/"blood"/name,src/name)
 shutil.copyfile(ROOT/"modules/02_arm64_recomp_rt/include/abi_mask.hpp",src/"abi_mask.hpp")
 for name in ("home","tmp","cache"):(work/name).mkdir()
 cc=Path(os.environ["BLOOD_CC"]);need(cc.is_absolute() and cc.is_file(),"absolute stock Clang required")
 env={"HOME":str(work/"home"),"TMPDIR":str(work/"tmp"),"PATH":str(cc.parent)+":/usr/bin:/bin","BLOOD_TOOLCHAIN":"local","BLOOD_STD_STORE":str(tc/"std-store"),"BLOOD_CC":str(cc),"BLOOD_PKG_CACHE":str(work/"cache"),"BLOOD_OFFLINE":"1","BLOOD_NO_VERDICT_CACHE":"1","SOURCE_DATE_EPOCH":"0"}
 need(re.search(r"clang version 18\.",run([cc,"--version"],env,src)) is not None and run([cc,"-dumpmachine"],env,src).strip().startswith("x86_64"),"stock x86_64 Clang18 required")
 b=tc/"blood";compiler_sha=sha(b);need(compiler_sha==profile["members"]["blood"]["sha256"] and run([b,"--version"],env,src).strip()==profile["banner"],"compiler identity")
 for args in (["check","--offline"],["--frozen","check","--offline"]):need(run([b,*args],env,src).strip()=="ok: check","check gate")
 for eng,mode in (("vm","--dev"),("native","--dev"),("native","--release")):
  t=run([b,"--frozen","test","--engine",eng,mode,"--offline"],env,src)
  need(re.findall(r"picked=(\d+) executed=(\d+) passed=(\d+) failed=(\d+) skipped=(\d+) refused=(\d+)",t)==[("10","10","10","0","0","0")],"incomplete suite")
 smoke=src/"component-smoke";run([b,"--frozen","build","--emit","exe","--release","--offline","-o",smoke],env,src);elf(smoke)
 need(run([smoke],env,src)=="Detached synthetic parity prototype.\n","smoke differs")
 so=src/"component.so";hdr=src/"component.h";run([b,"--frozen","build","--emit","cdylib","--emit-header",hdr,"--release","--offline","-o",so],env,src);elf(so,True)
 product_sha=sha(so);header_sha=sha(hdr);need(header_sha==HEADER_SHA,"generated ABI header differs from three prior hosted component proofs")
 header=hdr.read_text()
 lib=ctypes.CDLL(str(so),mode=ctypes.RTLD_LOCAL)
 dladdr=ctypes.CDLL(None).dladdr;dladdr.argtypes=[ctypes.c_void_p,ctypes.POINTER(DlInfo)];dladdr.restype=ctypes.c_int
 def loaded_symbol(fn):
  info=DlInfo();need(dladdr(ctypes.cast(fn,ctypes.c_void_p),ctypes.byref(info))!=0 and bool(info.dli_fname),"native symbol identity unavailable")
  p=Path(os.fsdecode(info.dli_fname));need(os.path.samefile(p,so) and sha(p)==product_sha,"native loaded library differs")
 bound={}
 for kind in BITS:
  name="portkit_register_"+kind+"_v1"
  need(re.search(r"\buint64_t\s+"+name+r"\s*\(\s*uint64_t\s+\w+\s*\)\s*;",header) is not None,"generated ABI symbol missing "+name)
  f=getattr(lib,name);f.argtypes=[ctypes.c_uint64];f.restype=ctypes.c_uint64;loaded_symbol(f);bound[kind]=f
 for name in ("blood_thread_enter","blood_last_trap_code","blood_cdylib_last_trap"):
  f=getattr(lib,name);f.argtypes=[];f.restype=ctypes.c_int32
 lib.blood_thread_leave.argtypes=[];lib.blood_thread_leave.restype=None
 actual=[];need(lib.blood_thread_enter()==0,"thread entry refused")
 try:
  for kind,value,want in rows:
   result=bound[kind](value);validate(result,want,lib.blood_last_trap_code(),lib.blood_cdylib_last_trap());actual.append((kind,value,result))
 finally:lib.blood_thread_leave()
 need(len(actual)==730 and digest(actual)==VECTOR_SHA,"native scalar corpus differs")
 for f in bound.values():loaded_symbol(f)
 consumer=src/"consumer";need(run(["c++","-dumpmachine"],env,src).strip().startswith("x86_64"),"native C++ compiler target")
 run(["c++","-std=c++17","-Wall","-Wextra","-Werror","-I",src,src/"portkit_consumer.cpp","-ldl","-o",consumer],env,src);elf(consumer)
 consumer_sha=sha(consumer);need(sha(so)==product_sha and sha(hdr)==header_sha,"library/header changed before consumer")
 result=subprocess.run([str(consumer),str(so)],env=env,cwd=src,capture_output=True,timeout=300)
 need(result.returncode==0 and result.stdout==b"C++17 consumer: 21450 checked register calls\n" and result.stderr==b"","C++ native receipt")
 print(result.stdout.decode("ascii"),end="",flush=True)
 need(sha(consumer)==consumer_sha and sha(so)==product_sha and sha(hdr)==header_sha and sha(b)==compiler_sha and sha(caller)==caller_sha,"product/compiler/caller changed")
 for name,row in profile["members"].items():
  if not name.startswith("std-store/") or row["type"]!="file":continue
  p=tc/name;need(p.stat().st_size==row["bytes"] and p.stat().st_mtime_ns==int(row["mtime_ns"]) and sha(p)==row["sha256"],"store changed")
 for name in files:need(sha(src/name)==PINS["blood/"+name],"staged source changed")
 need(sha(src/"abi_mask.hpp")==PINS["modules/02_arm64_recomp_rt/include/abi_mask.hpp"],"scalar header changed")
 check_pins()
 print(json.dumps({"scope":"native Linux x86_64 synthetic unsigned/bool scalar component only","fixture_ref":FIXTURE,"green_macos_parent":PARENT,"checkout_commit":os.environ.get("GITHUB_SHA"),"compiler":profile["banner"],"compiler_sha256":compiler_sha,"archive":profile["archive_sha256"],"store":profile["store_sha256"],"store_files":profile["store_files"],"store_bytes":profile["store_bytes"],"host":platform.machine(),"actual_native_linux_x64":True,"caller_sha256":caller_sha,"actual_loaded_library_matches":True,"suite_runs":3,"suite_each":10,"native_scalar_calls":len(actual),"vectors_per_symbol":146,"vector_sha256":digest(actual),"both_trap_queries_checked_per_scalar_call":True,"receipt_negative_controls":4,"cpp_calls":21450,"cpp_sha256":consumer_sha,"library_sha256":product_sha,"header_sha256":header_sha,"smoke_sha256":sha(smoke),"earlier_local_exact_receipt_retained":False,"game_or_loader_data_read":False,"release":False},sort_keys=True))
if __name__=="__main__":main()
