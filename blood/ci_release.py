#!/usr/bin/env python3
"""Verify a Blood component and produce an exact source-only archive. Python 3.12+.
No network, pushes, compiler redistribution, or modification of a source tree."""
from __future__ import annotations
import argparse, ctypes, hashlib, json, os, platform, re, shutil, subprocess, tarfile, tempfile, zipfile
from pathlib import Path, PurePosixPath
PIN = {
 "version": "0.0.28",
 "url": "https://github.com/anomalyco/blood/releases/download/v0.0.28/blood-0.0.28-linux-x86_64.tar.gz",
 "archive_sha256": "6722f48ec0407017595c0539682077132385607710f1657e3766884a6483365b",
 "archive_size": 149681457,
 "compiler_sha256": "988ce52183d0709b86602a9cc49d8a83282b25a636c196c384806868568cba10",
 "version_stdout": "blood 0.0.28 (#de7e0ab5, store vintage #b6a0044a)"
}
def digest(path:Path)->str:
 h=hashlib.sha256()
 with path.open("rb") as f:
  for block in iter(lambda:f.read(1024*1024),b""):h.update(block)
 return h.hexdigest()
def need(ok:bool,message:str):
 if not ok:raise RuntimeError(message)
def extract_compiler(archive:Path,target:Path)->Path:
 need(platform.system()=="Linux" and platform.machine() in ("x86_64","AMD64"),"this lock covers Linux x86_64 only")
 need(archive.stat().st_size==PIN["archive_size"] and digest(archive)==PIN["archive_sha256"],"compiler archive mismatch")
 target.mkdir()
 with tarfile.open(archive,"r:gz") as tar:
  members=tar.getmembers()
  need(0<len(members)<4096 and sum(m.size for m in members)<=1024**3,"toolchain archive limits")
  seen=set()
  for m in members:
   path=PurePosixPath(m.name)
   need(bool(path.parts) and not path.is_absolute() and ".." not in path.parts and "\\" not in m.name,"unsafe toolchain member")
   key=path.as_posix()
   need(key not in seen and (m.isfile() or m.isdir()),"duplicate or special toolchain member")
   seen.add(key)
  tar.extractall(target,members=members,filter="data")
 tool=target/"blood"
 need(tool.is_file() and os.access(tool,os.X_OK) and digest(tool)==PIN["compiler_sha256"],"compiler executable mismatch")
 p=subprocess.run([str(tool),"--version"],capture_output=True,text=True,timeout=20,check=True)
 need(p.stdout.strip()==PIN["version_stdout"],"unexpected Blood version")
 return tool
def run(argv:list[str],cwd:Path,env:dict[str,str])->str:
 p=subprocess.run(argv,cwd=cwd,env=env,text=True,capture_output=True,timeout=180)
 # Do not stream paths or environment data from the command logs.
 if p.returncode:
  raise RuntimeError("Blood command stopped (exit %d); use local logs to investigate"%p.returncode)
 need(not re.search(r"(?im)^\s*(?:error|warning):",p.stdout+p.stderr),"compiler diagnostics")
 return p.stdout+p.stderr
def native_check(d:Path,kind:str,expected:int)->int:
 lib=ctypes.CDLL(str(d/"component.so"))
 lib.blood_thread_enter.argtypes=[];lib.blood_thread_enter.restype=ctypes.c_int32
 lib.blood_thread_leave.argtypes=[];lib.blood_thread_leave.restype=None
 lib.blood_last_trap_code.argtypes=[];lib.blood_last_trap_code.restype=ctypes.c_int32
 text=(d/"tests.blood").read_text(encoding="utf-8")
 calls=[]
 if kind=="buildforge_page":
  pattern=r"\s*assert buildforge_page\.policy\.pt_load_mask\(([^)]+)\) == (-?\d+)\s*"
 elif kind=="portkit_register":
  pattern=r"\s*assert portkit_register\.abi\.narrow_(bool|u8|u16|u32|u64)\((\d+)u64\) == (\d+)u64\s*"
 else: raise RuntimeError("no native checker for kind")
 for line in text.splitlines():
  m=re.fullmatch(pattern,line)
  if not m:continue
  if kind=="buildforge_page":
   parts=m[1].split(", ")
   need(len(parts)==6 and all(re.fullmatch(r"\d+u64",x) for x in parts),"malformed generated vector")
   args=[int(x[:-3]) for x in parts]
   symbol="buildforge_pt_load_mask_v1"; want=int(m[2]);restype=ctypes.c_int32
  else:
   args=[int(m[2])]
   symbol="portkit_register_"+m[1]+"_v1";want=int(m[3]);restype=ctypes.c_uint64
  need(all(0<=v<1<<64 for v in args),"invalid u64 vector")
  calls.append((symbol,args,want,restype))
 need(len(calls)==expected,"incomplete generated native vectors")
 need(lib.blood_thread_enter()==0,"thread entry refused")
 try:
  for symbol,args,want,restype in calls:
   fn=getattr(lib,symbol);fn.argtypes=[ctypes.c_uint64]*len(args);fn.restype=restype
   actual=fn(*args)
   need(lib.blood_last_trap_code()==0 and actual==want,"native mismatch or trap")
 finally:lib.blood_thread_leave()
 return len(calls)
def check_package(project:Path,tool:Path,work:Path,out:Path,native:bool,consumer:bool=False)->dict:
 lock_file=project/"toolchain.lock.json"
 need(lock_file.is_file() and not lock_file.is_symlink() and lock_file.stat().st_size<=16384,"missing, linked or oversize toolchain lock")
 def unique(pairs):
  obj={}
  for key,val in pairs:
   need(key not in obj,"duplicate toolchain lock key")
   obj[key]=val
  return obj
 lock=json.loads(lock_file.read_text(),object_pairs_hook=unique)
 need(lock["compiler"]==PIN,"toolchain lock mismatch")
 kind=lock["component"]
 expected={"buildforge_page":(16,636,"policy.blood"),"portkit_register":(10,730,"abi.blood")}[kind]
 need(tuple(lock["test_counts"])==expected[:2],"fixed acceptance count mismatch")
 needed=["LICENSE","README.md","package.blood","main.blood","tests.blood",expected[2],"toolchain.lock.json","ci_release.py"]
 here=work/kind;here.mkdir()
 for f in needed:
  p=project/f
  need(p.is_file() and not p.is_symlink(),"missing or linked source member: "+f)
  shutil.copyfile(p,here/f)
 before={f:digest(here/f) for f in needed}
 home=work/(kind+"-home");home.mkdir()
 tmp=work/(kind+"-tmp");tmp.mkdir()
 env=os.environ.copy();env.update({"HOME":str(home),"TMPDIR":str(tmp),"BLOOD_OFFLINE":"1","BLOOD_CACHE_DIR":str(work/(kind+"-cache"))})
 version=run([str(tool),"--version"],here,env).strip()
 need(version==PIN["version_stdout"],"wrong compiler version")
 run([str(tool),"check"],here,env)
 run([str(tool),"--frozen","check"],here,env)
 vm=run([str(tool),"--frozen","test","--engine","vm"],here,env)
 m=re.search(r"executed=(\d+) passed=(\d+) failed=(\d+) skipped=(\d+) refused=(\d+)",vm)
 need(m is not None and tuple(map(int,m.groups()))==(expected[0],expected[0],0,0,0),"VM gate incomplete")
 native_count=0
 if native:
  need(bool(shutil.which("clang") or env.get("BLOOD_CC")),"native mode needs Clang 16+")
  run([str(tool),"--frozen","build","--emit","cdylib","-o",str(here/"component.so"),"--emit-header",str(here/"component.h")],here,env)
  native_count=native_check(here,kind,expected[1])
  if consumer:
   cxx=shutil.which("c++")
   need(cxx is not None,"C++17 compiler required for the explicit consumer probe")
   inc=project.parent/"modules/02_arm64_recomp_rt/include";probe=project/"portkit_consumer.cpp"
   need(inc.is_dir() and probe.is_file(),"consumer probe requires the complete portkit checkout")
   run([cxx,"-std=c++17","-Wall","-Wextra","-Werror","-I",str(inc),"-I",str(here),str(probe),"-ldl","-o",str(here/"consumer")],here,env)
   receipt=run([str(here/"consumer"),str(here/"component.so")],here,env).strip()
   need(receipt=="C++17 consumer: 21450 checked register calls","compiled C++17 consumer did not pass")
 need(all(digest(here/f)==v for f,v in before.items()),"source changed during verification")
 need(all(digest(project/f)==v for f,v in before.items()),"original source changed during verification")
 # Compiler, working store, generated headers and binaries stay out.
 result={"component":kind,"compiler":PIN,"source_sha256":before,"vm_suites":expected[0],"linux_native_calls":native_count}
 if consumer:result["cpp17_reference_calls"]=21450
 final=out/(kind+"-source.zip")
 with zipfile.ZipFile(final,"x",zipfile.ZIP_DEFLATED) as z:
  for f in sorted(needed):
   zi=zipfile.ZipInfo(f,date_time=(1980,1,1,0,0,0));zi.compress_type=zipfile.ZIP_DEFLATED
   z.writestr(zi,(here/f).read_bytes())
  zi=zipfile.ZipInfo("SOURCE-MANIFEST.json",date_time=(1980,1,1,0,0,0));zi.compress_type=zipfile.ZIP_DEFLATED
  z.writestr(zi,json.dumps(result,sort_keys=True,indent=2)+"\n")
 with zipfile.ZipFile(final) as z:
  need(z.testzip() is None and set(z.namelist())==set(needed)|{"SOURCE-MANIFEST.json"},"source archive invalid")
  for f,h in before.items():need(hashlib.sha256(z.read(f)).hexdigest()==h,"source archive digest mismatch")
 result["archive_sha256"]=digest(final)
 print(json.dumps(result,sort_keys=True))
 return result
def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument("--archive",type=Path,required=True)
 p.add_argument("--project",type=Path,action="append",required=True)
 p.add_argument("--out",type=Path,required=True)
 p.add_argument("--native",action="store_true")
 p.add_argument("--cpp-consumer",action="store_true",help="Additionally compile the optional C++17 register consumer (full checkout only)")
 args=p.parse_args()
 need(not args.cpp_consumer or args.native,"--cpp-consumer requires --native")
 args.out.mkdir(exist_ok=True,parents=True)
 # Shared verified extraction for one or more explicitly selected source packages.
 with tempfile.TemporaryDirectory(prefix="blood-source-ci-") as d:
  work=Path(d)
  tool=extract_compiler(args.archive.resolve(),work/"toolchain")
  for project in args.project:check_package(project.resolve(),tool,work,args.out.resolve(),args.native,args.cpp_consumer)
if __name__=="__main__":main()
