#!/usr/bin/env python3
"""Pinned no-install Blood Windows x64 gate. Separate native and ARM-host compatibility modes."""
from __future__ import annotations
import argparse, ctypes, hashlib, json, os, re, shutil, struct, subprocess, sys, tempfile
from pathlib import Path
from contextlib import contextmanager
import time
from stage_archive import PINS, stage, sha_file
from pe_probe import X64, ARM64, inspect, query_process, classify, inprocess_pair
from win_observe import run_observed

VERSION="0.0.28"
TARGET="windows-x64"
CASES={"buildforge_page":(16,636,"policy.blood"),"portkit_register":(10,730,"abi.blood")}
LIBS=("kernel32.lib","synchronization.lib","bcrypt.lib","ws2_32.lib","legacy_stdio_definitions.lib","msvcrt.lib","ucrt.lib","vcruntime.lib")

def need(value,message):
 if not value:raise RuntimeError(message)
def expected_route(machine):
 if machine==X64:return "windows-x64-native-host"
 if machine==ARM64:return "windows-x64-on-arm64-compatibility"
 raise RuntimeError("unsupported expected Windows host")
def windows_x64(expected_host):
 need(os.name=="nt" and struct.calcsize("P")==8,"actual Windows 64-bit Python required")
 p=query_process()
 need(p["host_machine"]==expected_host,"actual Windows host architecture differs from requested mode")
 caller=inspect(p["image_path"])
 route=classify(p["host_machine"],p["reported_process_machine"],caller,expected_machine=X64,expected_role="exe")
 need(route["route"]==expected_route(expected_host),"actual x64 Python caller does not match requested route")
 return {"host_machine":p["host_machine"],"process_machine":p["reported_process_machine"],"caller":caller}
def run(args,work,env,timeout=180):
 p=subprocess.run([str(x) for x in args],cwd=work,env=env,capture_output=True,text=True,errors="replace",timeout=timeout)
 if p.returncode:
  msg=(p.stdout+p.stderr).replace(str(work),"<source>")
  for key in ("TEMP","TMP","LOCALAPPDATA","USERPROFILE","BLOOD_STD_STORE"):
   if env.get(key):msg=msg.replace(env[key],"<isolated>")
  lines=[s for s in msg.splitlines() if re.search(r"(error:|failed|refused|missing|not supported)",s,re.I)]
  raise RuntimeError("isolated command failed (exit %d): %s"%(p.returncode," | ".join(lines[-5:])[:1600]))
 return p.stdout+p.stderr
def observed(exe,args,work,env,expected_host,timeout=180):
 proof,out,err=run_observed(exe,args,work,env,expected_host,X64,timeout)
 need(proof["rc"]==0 and proof["actual_image_matches"] and proof["process_executed"] and proof["architecture"]["route"]==expected_route(expected_host),"observed child failed or route did not match requested host")
 return out.decode("utf-8",errors="strict").strip(),proof
def isolated_sdk_env(env):
 # Only Windows toolchain environment names; discard runner credentials and
 # unrelated app, proxy, network, package-manager and CI variables.
 names={"PATH","LIB","LIBPATH","INCLUDE","COMSPEC","SYSTEMROOT","WINDIR","SYSTEMDRIVE","PATHEXT",
        "PROGRAMFILES","PROGRAMFILES(X86)","PROGRAMW6432","PROCESSOR_ARCHITECTURE","NUMBER_OF_PROCESSORS",
        "OS","LOCALE","USERPROFILE","HOMEDRIVE","HOMEPATH","HOME","APPDATA","LOCALAPPDATA","TEMP","TMP",
        "WINDOWSLIBPATH","PLATFORM","PREFERREDTOOLARCHITECTURE"}
 prefixes=("WINDOWSSDK","UCRT","UNIVERSALCRT","VCTOOLS","VCINSTALL","VSCMD_","VSINSTALL","VISUALSTUDIO",
           "EXTENSIONSDK","NETFXSDK","FRAMEWORK")
 return {k.upper():v for k,v in env.items() if k.upper() in names or k.upper().startswith(prefixes)}
def msvc_environment(work,expected_host):
 # The actual Windows runner, not an assumed environment variable, selects
 # installed x64 MSVC desktop workload and SDK. No install or global PATH edit.
 vswhere=Path(os.environ.get("ProgramFiles(x86)",r"C:\Program Files (x86)"))/"Microsoft Visual Studio/Installer/vswhere.exe"
 need(vswhere.is_file(),"Visual Studio Installer vswhere unavailable")
 p=subprocess.run([str(vswhere),"-latest","-products","*","-requires","Microsoft.VisualStudio.Component.VC.Tools.x86.x64","-property","installationPath"],capture_output=True,text=True,check=True,timeout=20)
 root=p.stdout.strip()
 need(bool(root) and "\n" not in root,"x64 C++ workload not uniquely found")
 dev=Path(root)/"Common7/Tools/VsDevCmd.bat"
 need(dev.is_file(),"VsDevCmd not found")
 cmd=Path(os.environ.get("SystemRoot",r"C:\Windows"))/"System32/cmd.exe"
 need(cmd.is_file(),"Windows command interpreter missing")
 # Pass a literal Windows command line, not C-runtime argv quoting: cmd parses
 # the contents after /c itself, including the quoted space-bearing batch path.
 host_arch="arm64" if expected_host==ARM64 else "x64"
 command=f'"{cmd}" /d /u /c call "{dev}" -arch=x64 -host_arch={host_arch} >nul && set'
 p=subprocess.run(command,executable=str(cmd),cwd=work,capture_output=True,timeout=60,check=True)
 env={}
 for line in p.stdout.decode("utf-16-le").splitlines():
  k,sep,v=line.partition("=")
  if sep and k:env[k.upper()]=v
 env=isolated_sdk_env(env)
 need(env.get("VSCMD_ARG_TGT_ARCH","").lower()=="x64","MSVC target is not x64")
 path=env.get("PATH","")
 cc=shutil.which("clang.exe",path=path)
 lld=shutil.which("lld-link.exe",path=path)
 need(cc and lld,"Clang and lld-link required (official Windows guide)")
 version=run([cc,"--version"],work,env).splitlines()[0]
 major=re.search(r"clang version\s+(\d+)",version,re.I)
 need(major and int(major[1])>=16,"Clang 16+ required")
 dirs=[Path(x) for x in env.get("LIB","").split(os.pathsep) if x]
 missing=[name for name in LIBS if not any((d/name).is_file() for d in dirs)]
 need(not missing,"missing Windows SDK/UCRT link libraries: "+", ".join(missing))
 env["BLOOD_CC"]=cc
 return env,version
def source_copy(project,d):
 need(not project.is_symlink(),"linked project root")
 lock=project/"toolchain.lock.json"
 need(lock.is_file() and not lock.is_symlink() and lock.stat().st_size<=16384,"invalid original source lock")
 row=json.loads(lock.read_text(encoding="utf-8"))
 kind=row["component"]; suites,count,policy=CASES[kind]
 need(row["compiler"]["version"]==VERSION and tuple(row["test_counts"])==(suites,count),"version/case lock mismatch")
 names=["LICENSE","README.md","package.blood","main.blood","tests.blood",policy,"toolchain.lock.json","ci_release.py"]
 d.mkdir()
 pins={}
 for name in names:
  p=project/name
  need(p.is_file() and not p.is_symlink(),"missing or linked source member "+name)
  data=p.read_bytes()
  need(not (name.endswith(".blood") and b"\r\n" in data),"Blood requires LF checkout")
  pins[name]=hashlib.sha256(data).hexdigest()
  (d/name).write_bytes(data)
 return kind,suites,count,pins
def parse_vectors(d,kind,expected):
 text=(d/"tests.blood").read_text(encoding="utf-8")
 calls=[]
 for line in text.splitlines():
  if kind=="buildforge_page":
   m=re.fullmatch(r"\s*assert buildforge_page\.policy\.pt_load_mask\(([^)]+)\) == (-?\d+)\s*",line)
   if not m:continue
   raw=m[1].split(", ")
   need(len(raw)==6 and all(re.fullmatch(r"\d+u64",x) for x in raw),"invalid generated tuple")
   args=[int(x[:-3]) for x in raw]
   symbol="buildforge_pt_load_mask_v1";want=int(m[2]);restype=ctypes.c_int32
  else:
   m=re.fullmatch(r"\s*assert portkit_register\.abi\.narrow_(bool|u8|u16|u32|u64)\((\d+)u64\) == (\d+)u64\s*",line)
   if not m:continue
   args=[int(m[2])]
   symbol="portkit_register_"+m[1]+"_v1";want=int(m[3]);restype=ctypes.c_uint64
  need(all(0<=v<1<<64 for v in args),"u64 argument out of range")
  calls.append((symbol,args,want,restype))
 need(len(calls)==expected,"incomplete native fixture vector set")
 need(len({(symbol,tuple(args)) for symbol,args,_,_ in calls})==expected,"duplicate native fixture vector")
 return calls
def dll_worker(d,kind,expected,expected_host):
 host=windows_x64(expected_host); pe=inspect(d/"component.dll")
 abi=inprocess_pair(host["host_machine"],host["process_machine"],host["caller"],pe)
 need(abi["route"]==expected_route(expected_host),"caller/DLL route mismatch")
 lib=ctypes.CDLL(str((d/"component.dll").resolve()))
 lib.blood_thread_enter.argtypes=[];lib.blood_thread_enter.restype=ctypes.c_int32
 lib.blood_thread_leave.argtypes=[];lib.blood_thread_leave.restype=None
 lib.blood_last_trap_code.argtypes=[];lib.blood_last_trap_code.restype=ctypes.c_int32
 calls=parse_vectors(d,kind,expected)
 # Resolve and freeze ctypes signatures before any thread starts.
 prepared=[]
 for symbol,args,want,restype in calls:
  fn=getattr(lib,symbol);fn.argtypes=[ctypes.c_uint64]*len(args);fn.restype=restype
  prepared.append((fn,args,want))
 passes=registered_passes(lib,prepared)
 total=sum(c for _,c in passes)
 print(json.dumps({"native_dll_cases":len(calls),"native_dll_calls":total,"distinct_registered_threads":len({t for t,_ in passes}),
                   "per_thread_cases":[c for _,c in passes],"trap_checked_every_call":True,"actual_caller_dll_abi":abi["route"],
                   "caller_sha256":abi["caller_sha256"],"dll_sha256":abi["dll_sha256"]},sort_keys=True))

def registered_passes(lib,calls):
 from concurrent.futures import ThreadPoolExecutor
 from threading import Barrier, get_native_id
 barrier=Barrier(4,timeout=20)
 def check(parallel):
  entered=False
  try:
   need(lib.blood_thread_enter()==0,"Blood thread entry refused")
   entered=True
   if parallel:barrier.wait()
   for fn,args,want in calls:
    value=fn(*args)
    need(lib.blood_last_trap_code()==0 and value==want,"actual DLL mismatch or trap")
   return get_native_id(),len(calls)
  except BaseException:
   if parallel:barrier.abort()
   raise
  finally:
   if entered:lib.blood_thread_leave()
 main=check(False)
 with ThreadPoolExecutor(max_workers=4) as pool:
  work=[pool.submit(check,True) for _ in range(4)]
  passes=[main]+[f.result() for f in work]
 need(len({t for t,_ in passes})==5 and all(c==len(calls) for _,c in passes),"incomplete registered thread proof")
 return passes
def make_runtime_dirs(project, runtime):
 project=project.resolve();runtime=runtime.resolve()
 need(not runtime.is_relative_to(project),"runtime state must be outside source")
 runtime.mkdir()
 for sub in ("home","app","cache","tmp"):(runtime/sub).mkdir()
 return runtime
def check_runtime_layout(parent):
 # Regression: reject an equal or nested state path before creating anything in source.
 parent.mkdir();src=parent/"project";src.mkdir();marker=src/"sentinel";marker.write_bytes(b"unchanged")
 for bad in (src,src/"bad-cache",src/"missing"/"bad-cache"):
  try:make_runtime_dirs(src,bad)
  except RuntimeError as exc:need(str(exc)=="runtime state must be outside source","wrong rejection")
  else:raise RuntimeError("accepted runtime state in checkout")
 runtime=make_runtime_dirs(src,parent/"runtime")
 need({p.name for p in runtime.iterdir()}=={"home","app","cache","tmp"},"incomplete runtime state")
 need(list(src.iterdir())==[marker] and marker.read_bytes()==b"unchanged","source tree mutated")
def one(project,toolroot,work,expected_host,consumer=False,kit_args=None):
 d=work/(project.parent.name.replace(" ","_")+"-source")
 kind,suites,count,pins=source_copy(project,d)
 # Static mode also parses all exact vectors; this is only source/architecture prep.
 parse_vectors(d,kind,count)
 result={"component":kind,"source_sha256":pins,"expected_vm_suites":suites,"expected_native_cases":count,
         "windows_native_verified":False,"windows_x64_compatibility_verified":False,"windows_program_executed":False}
 if expected_host is None:return result
 host=windows_x64(expected_host)
 env,clang=msvc_environment(work,expected_host)
 # Blood refuses to place a compiler cache inside its project. Keep all
 # process-local state beside the source, also on Windows with short TEMP paths.
 runtime=make_runtime_dirs(d,work/"runtime")
 env.update({"HOME":str(runtime/"home"),"USERPROFILE":str(runtime/"home"),"LOCALAPPDATA":str(runtime/"app"),"APPDATA":str(runtime/"app"),
             "TEMP":str(runtime/"tmp"),"TMP":str(runtime/"tmp"),"BLOOD_CACHE_DIR":str(runtime/"cache"),
             "BLOOD_HOME":str(runtime/"home"),"BLOOD_OFFLINE":"1","BLOOD_CPU":"x86-64",
             "BLOOD_STD_STORE":str(toolroot/"share/blood/std-store")})
 tool=toolroot/"bin/blood.exe"
 version,compiler_observation=observed(tool,["--version"],d,env,expected_host)
 need(re.fullmatch(r"blood "+re.escape(VERSION)+r"(?: \([^\r\n]+\))?",version),"unexpected native Blood banner")
 run([tool,"check"],d,env);run([tool,"--frozen","check"],d,env)
 vm=run([tool,"--frozen","test","--engine","vm"],d,env)
 ok=re.search(r"executed=(\d+) passed=(\d+) failed=(\d+) skipped=(\d+) refused=(\d+)",vm)
 need(ok and tuple(map(int,ok.groups()))==(suites,suites,0,0,0),"VM did not run every required suite")
 exe=d/"component-smoke.exe";dll=d/"component.dll";header=d/"component.h"
 run([tool,"--frozen","build","--target",TARGET,"--emit","exe","-o",exe],d,env,timeout=300)
 exe_pe=inspect(exe)
 classify(host["host_machine"],host["process_machine"],exe_pe,expected_machine=X64,expected_role="exe")
 smoke,exe_observation=observed(exe,[],d,env,expected_host)
 need(smoke=="Detached synthetic parity prototype.","real native executable output mismatch")
 run([tool,"--frozen","build","--target",TARGET,"--emit","cdylib","-o",dll,"--emit-header",header],d,env,timeout=300)
 dll_pe=inspect(dll)
 abi=inprocess_pair(host["host_machine"],host["process_machine"],host["caller"],dll_pe)
 need(abi["route"]==expected_route(expected_host),"caller/DLL architecture mismatch")
 header_text=header.read_text(encoding="utf-8")
 for symbol,_,_,_ in parse_vectors(d,kind,count):
  need(re.search(r"\b"+re.escape(symbol)+r"\s*\(",header_text),"generated API header is incomplete")
 # Fresh Python subprocess owns the DLL handle, exits before temp cleanup.
 worker_observation,worker_out,_=run_observed(sys.executable,["-B",Path(__file__).resolve(),"--dll-worker",d,kind,str(count),str(expected_host)],d,env,expected_host,X64)
 need(worker_observation["rc"]==0 and worker_observation["actual_image_matches"] and worker_observation["process_executed"] and worker_observation["architecture"]["route"]==expected_route(expected_host),"observed DLL worker failed")
 proof=json.loads(worker_out)
 need(proof["caller_sha256"]==worker_observation["image"]["sha256"] and proof["actual_caller_dll_abi"]==expected_route(expected_host),"worker caller identity mismatch")
 result["dll_worker_observation"]=worker_observation
 need(proof["native_dll_cases"]==count and proof["native_dll_calls"]==5*count and proof["distinct_registered_threads"]==5 and proof["per_thread_cases"]==[count]*5 and proof["trap_checked_every_call"] is True and proof["dll_sha256"]==dll_pe["sha256"],"incomplete actual native DLL proof")
 if consumer:
  compiler=shutil.which("cl.exe",path=env["PATH"]);need(compiler is not None,"MSVC C++17 compiler required for native consumer")
  inc=project.parent/"modules/02_arm64_recomp_rt/include";probe=project/"portkit_consumer.cpp"
  need(inc.is_dir() and probe.is_file(),"complete checkout with portkit C++17 headers required")
  hostexe=d/"cpp17-consumer.exe"
  run([compiler,"/nologo","/std:c++17","/MD","/EHsc","/permissive-","/W4","/WX","/I"+str(inc),"/I"+str(d),probe,"/Fe:"+str(hostexe)],d,env)
  obs,out,err=run_observed(hostexe,[str(dll)],d,env,expected_host,X64,timeout=180)
  need(obs["actual_image_matches"] and obs["process_executed"] and obs["architecture"]["route"]==expected_route(expected_host),"C++ host image/architecture guard failed")
  if obs["rc"]!=0:
   message=err.decode("utf-8",errors="replace").strip()
   markers=",".join(re.findall(r"^consumer:(start|loaded|resolved|entered|first-vectors|all-vectors|left)\r?$",message,re.M))
   last=message.splitlines()[-1] if message else ""
   known=re.fullmatch(r"consumer failed: (?:open failed(?: win32=\d+)?|missing public symbol|registration failed|C\+\+/Blood register mismatch or trap|incomplete consumer test)",last)
   raise RuntimeError("C++ host exited 0x%08X after [%s]: %s"%(obs["rc"],markers,last if known else "no reported exception"))
  text=out.decode("utf-8",errors="strict").strip()
  need(text=="C++17 consumer: 21450 checked register calls","compiled C++17 consumer did not pass")
  result.update({"cpp17_reference_calls":21450,"cpp17_consumer_process":obs})
 need(all(sha_file(d/n)==v and sha_file(project/n)==v for n,v in pins.items()),"source bytes changed")
 result.update({"windows_native_verified":expected_host==X64,"windows_x64_compatibility_verified":expected_host==ARM64,"windows_program_executed":True,"windows_x64_route":expected_route(expected_host),"blood_banner":version,"clang_banner":clang,
                "actual_host_machine":host["host_machine"],"actual_process_machine":host["process_machine"],
                "vm_suites_passed":suites,"compiler_observation":compiler_observation,"exe_observation":exe_observation,
                "exe_pe":exe_pe,"exe_stdout":smoke,"dll_pe":dll_pe,"ffi_header_sha256":sha_file(header),
                "dll_proof":proof})
 if kit_args is not None:
  from developer_kit import package
  result["developer_kit"]=package(project,d,toolroot,result,*kit_args)
 return result
@contextmanager
def owned_job_directory():
 # A defunct compiler helper can still be closing a temp file on Windows.
 # Windows can briefly hold the completed compiler or emulated PE during cleanup.
 # Retry only access/sharing/emptiness failures on our newly created directory.
 # Never change ACLs, ignore a persistent error, or accept incomplete cleanup.
 folder=tempfile.TemporaryDirectory(prefix="blood-win-gate-",delete=False)
 try:yield folder.name
 finally:
  for delay in (0,.05,.1,.2,.4,.8,1.6,2.0,3.0,4.0):
   if delay:time.sleep(delay)
   try:folder.cleanup()
   except OSError as exc:
    if getattr(exc,"winerror",None) not in (5,32,145):raise
    if delay==4.0:raise
   else:break
  need(not Path(folder.name).exists(),"temporary gate directory not removed")

def main():
 if len(sys.argv)>1 and sys.argv[1]=="--dll-worker":
  need(len(sys.argv)==6,"invalid internal DLL worker args")
  dll_worker(Path(sys.argv[2]),sys.argv[3],int(sys.argv[4]),int(sys.argv[5]));return
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument("--archive",type=Path,required=True)
 p.add_argument("--project",type=Path,action="append",required=True)
 p.add_argument("--receipt",type=Path,required=True)
 mode=p.add_mutually_exclusive_group(required=True)
 mode.add_argument("--inspect-only",action="store_true")
 mode.add_argument("--native",action="store_true")
 mode.add_argument("--arm-compat",action="store_true",help="require actual Windows ARM64 host and matching x64 caller; not native ARM64")
 p.add_argument("--kit-output",type=Path,help="fresh output ZIP outside source, native x64 build only")
 p.add_argument("--kit-commit");p.add_argument("--kit-source-base")
 p.add_argument("--cpp-consumer",action="store_true",help="Additionally compile the optional C++17 consumer from the full portkit checkout")
 args=p.parse_args()
 expected_host=X64 if args.native else ARM64 if args.arm_compat else None
 kit_args=None
 if any((args.kit_output,args.kit_commit,args.kit_source_base)):
  need(args.native and len(args.project)==1 and all((args.kit_output,args.kit_commit,args.kit_source_base)),"kit production requires one native x64 project and all provenance arguments")
  kit_args=(args.kit_output.resolve(),args.kit_commit,args.kit_source_base)
 need(not args.cpp_consumer or expected_host is not None,"integration proof requires a Windows execution mode")
 if expected_host is not None:windows_x64(expected_host) # fail before staging PE on wrong host
 need(not args.receipt.exists(),"receipt exists")
 with owned_job_directory() as temp:
  w=Path(temp);check_runtime_layout(w/"layout-check");r=stage(args.archive.resolve(),w/"toolchain",VERSION)
  results=[]
  for i,project in enumerate(args.project):
   need(not project.is_symlink(),"linked project root")
   job=w/f"job{i}";job.mkdir()
   results.append(one(project.resolve(),w/"toolchain",job,expected_host,args.cpp_consumer,kit_args))
  receipt={"target":TARGET,"compiler":r,"mode":expected_route(expected_host) if expected_host is not None else "static-inspection-only",
           "projects":results,"native_windows_verified":bool(args.native and all(x["windows_native_verified"] for x in results)),
           "windows_x64_compatibility_verified":bool(args.arm_compat and all(x["windows_x64_compatibility_verified"] for x in results)),
           "native_arm64_or_android_qualified":False,"binaries_redistributed":False}
  args.receipt.parent.mkdir(parents=True,exist_ok=True)
  with args.receipt.open("x",encoding="utf-8") as f:f.write(json.dumps(receipt,indent=2,sort_keys=True)+"\n")
 print(json.dumps({"mode":receipt["mode"],"components":[x["component"] for x in results],"native_windows_verified":receipt["native_windows_verified"],"windows_x64_compatibility_verified":receipt["windows_x64_compatibility_verified"]}))
if __name__=="__main__":main()
