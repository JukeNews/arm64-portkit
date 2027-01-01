"""Native Windows x64 Portkit integer ABI only; no Android or product execution."""
import ctypes,json,os,re,shutil,sys
from pathlib import Path
from ctypes import wintypes
from stage030 import stage,sha,need,run
ROOT=Path(__file__).resolve().parents[2]
PINS={
"blood/abi.blood":"18203edf0f628a8beeae689eb8ea9b0acff7e6abc4e3d3cc9abaca567b5ee8e1",
"blood/main.blood":"5612c9afd6e448b3677ff22340139c89b05d9737be840cea24fed743e92fd79c",
"blood/package.blood":"e834da04cfce9cf84e1018932839193d2bd42603db93d9f17d396271b4102364",
"blood/tests.blood":"8c1664beb72d2dcb86b2bd1fe95602a8af6f67da35e29b8c78ff41b508ebff32",
"blood/portkit_consumer.cpp":"da076eac3983c9965e51e0e55dcdce3eb06752d018681d20bde93677ff154715",
"modules/02_arm64_recomp_rt/include/abi_mask.hpp":"cb850e211331e1bcdc50f9f4df629bc96018f404f7a22c9d350553f6601e6a03",
"blood/windows/ci_windows.py":"485286eaa41534ea288232e16e283b3169b57c473819bbbf6cbcaecf55da87b5",
"blood/windows/pe_probe.py":"d7be789fff9b3d47cc5b3a2ec03e93c7d070e69f0137e1fa888ee918247dd953",
"blood/windows/win_observe.py":"6fae5cfa6be645d4a861e4e8e0f5facfab04aa3e162d0222633b0d3d3ce28bbc",
"blood/windows/stage_archive.py":"c75ba1f6cd11c2289af0c4dcf1ba6ad1ebe89a56c54ee340159e3ee6c7c69533",
"blood/windows/pins-windows.json":"5e39e6e522b8780298226814b8788a2ca9efda6fed1fa14da839a82de0d9471b"}
def check_pins():
 for n,h in PINS.items():
  p=ROOT/n;need(p.is_file() and not p.is_symlink() and sha(p)==h,"source SHA differs: "+n)
def helpers():
 check_pins();sys.path.insert(0,str(ROOT/"blood/windows"))
 import ci_windows,pe_probe,win_observe
 return ci_windows,pe_probe,win_observe
def worker(d):
 ci,pe,_=helpers();host=ci.native_x64();p=d/"component.dll";need(p.is_file() and not p.is_symlink(),"invalid DLL");p=p.resolve(strict=True);before=pe.inspect(p)
 abi=pe.inprocess_pair(host["host_machine"],host["process_machine"],host["caller"],before);need(abi["route"]=="windows-x64-native-host","native DLL route required")
 lib=ctypes.CDLL(str(p),winmode=0x100|0x800);k=ctypes.WinDLL("kernel32.dll",use_last_error=True);fn=k.GetModuleFileNameW;fn.argtypes=[wintypes.HMODULE,wintypes.LPWSTR,wintypes.DWORD];fn.restype=wintypes.DWORD
 buf=ctypes.create_unicode_buffer(32768);n=fn(lib._handle,buf,len(buf));need(0<n<len(buf)-1 and os.path.samefile(buf.value,p) and sha(Path(buf.value))==before["sha256"],"DLL identity mismatch")
 lib.blood_thread_enter.argtypes=[];lib.blood_thread_enter.restype=ctypes.c_int32
 lib.blood_thread_leave.argtypes=[];lib.blood_thread_leave.restype=None
 lib.blood_last_trap_code.argtypes=[];lib.blood_last_trap_code.restype=ctypes.c_int32
 lib.blood_cdylib_last_trap.argtypes=[];lib.blood_cdylib_last_trap.restype=ctypes.c_int32
 need(sha(d/"tests.blood")==PINS["blood/tests.blood"],"fixture mismatch")
 rows=ci.parse_vectors(d,"portkit_register",730);prepared=[]
 symbols={f"portkit_register_{t}_v1" for t in ("bool","u8","u16","u32","u64")};need({sym for sym,*_ in rows}==symbols and all(sum(row[0]==name for row in rows)==146 for name in symbols),"wrong symbol census")
 for sym,args,want,restype in rows:
  f=getattr(lib,sym);f.argtypes=[ctypes.c_uint64];f.restype=ctypes.c_uint64
  def checked(*a,fn=f):
   v=fn(*a);need(lib.blood_cdylib_last_trap()==0,"trap flag");return v
  prepared.append((checked,args,want))
 passes=ci.registered_passes(lib,prepared);need(len(passes)==5 and len({t for t,n in passes})==5 and all(n==730 for t,n in passes),"ABI census")
 need(sha(p)==before["sha256"] and sha(d/"tests.blood")==PINS["blood/tests.blood"],"fixture mutated")
 print(json.dumps({"native_dll_cases":730,"native_dll_calls":sum(n for t,n in passes),"distinct_registered_threads":5,"per_thread_cases":[n for t,n in passes],"trap_checked_every_call":True,"actual_loaded_dll_matches":True,"actual_caller_dll_abi":abi["route"],"caller_sha256":abi["caller_sha256"],"dll_sha256":abi["dll_sha256"]},sort_keys=True))
def main():
 ci,pe,obs=helpers();ci.native_x64();archive,tc,scratch=map(Path,sys.argv[1:4]);profile=json.loads(Path(__file__).with_name("full-census.json").read_text());stage(archive,tc,profile)
 for name in profile["profile"]["exe"]:
  script=scratch/"verify-signature.ps1";script.write_text("param([string]$p) $s=Get-AuthenticodeSignature -LiteralPath $p; if ($s.Status -ne 'Valid' -or !$s.TimeStamperCertificate -or $s.SignerCertificate.Subject -notmatch 'Anomaly Innovations') { exit 1 }; Write-Output 'Official signed compiler trust PASS'",encoding="utf-8")
  run(["pwsh","-NoProfile","-File",script,tc/name],os.environ.copy(),scratch)
 work=scratch/"source";work.mkdir()
 for n in ("main.blood","package.blood","abi.blood","tests.blood","portkit_consumer.cpp"):shutil.copyfile(ROOT/"blood"/n,work/n)
 shutil.copyfile(ROOT/"modules/02_arm64_recomp_rt/include/abi_mask.hpp",work/"abi_mask.hpp")
 env=ci.isolated_sdk_env(os.environ)
 for n in ("home","tmp","cache"):(scratch/n).mkdir()
 env.update(HOME=str(scratch/"home"),USERPROFILE=str(scratch/"home"),LOCALAPPDATA=str(scratch/"home"),APPDATA=str(scratch/"home"),TEMP=str(scratch/"tmp"),TMP=str(scratch/"tmp"),BLOOD_PKG_CACHE=str(scratch/"cache"),BLOOD_TOOLCHAIN="local",BLOOD_STD_STORE=str(tc/"share/blood/std-store"),BLOOD_CC=os.environ["BLOOD_CC"],BLOOD_OFFLINE="1",BLOOD_NO_VERDICT_CACHE="1",SOURCE_DATE_EPOCH="0")
 b=tc/"bin/blood.exe";need(run([b,"--version"],env,work).strip()==profile["expected_upstream_banner"],"banner")
 run([b,"check","--offline"],env,work);run([b,"--frozen","check","--offline"],env,work)
 for eng,mode in (("vm","--dev"),("native","--dev"),("native","--release")):
  t=run([b,"--frozen","test","--engine",eng,mode,"--offline"],env,work);need("picked=10 executed=10 passed=10 failed=0 skipped=0 refused=0" in t,"suite census")
 smoke=work/"component-smoke.exe";dll=work/"component.dll";hdr=work/"component.h"
 run([b,"--frozen","build","--target","windows-x64","--emit","exe","--release","--offline","-o",smoke],env,work)
 proof,out,err=obs.run_observed(smoke,[],work,env,0x8664,0x8664);need(proof["rc"]==0 and proof["actual_image_matches"] and proof["process_executed"] and proof["architecture"]["route"]=="windows-x64-native-host" and out==b"Detached synthetic parity prototype.\n" and not err,"smoke")
 run([b,"--frozen","build","--target","windows-x64","--emit","cdylib","--emit-header",hdr,"--release","--offline","-o",dll],env,work)
 python=Path(sys.executable);proof,out,err=obs.run_observed(python,["-B",Path(__file__).resolve(),"--worker",work],work,env,0x8664,0x8664,timeout=300)
 need(proof["rc"]==0 and proof["actual_image_matches"] and proof["process_executed"] and proof["architecture"]["route"]=="windows-x64-native-host" and not err,"caller proof")
 result=json.loads(out);need(result["caller_sha256"]==proof["image"]["sha256"] and result["dll_sha256"]==sha(dll) and result["native_dll_calls"]==3650 and result["distinct_registered_threads"]==5 and result["native_dll_cases"]==730 and result["per_thread_cases"]==[730]*5 and result["actual_loaded_dll_matches"] is True and result["trap_checked_every_call"] is True,"ABI receipt")
 for sym in ("blood_thread_enter","blood_thread_leave","blood_last_trap_code",*(f"portkit_register_{t}_v1" for t in ("bool","u8","u16","u32","u64"))):need(re.search(r"\b"+re.escape(sym)+r"\s*\(",hdr.read_text(encoding="utf-8")),"generated header symbol missing")
 consumer=work/"cpp17-consumer.exe"
 run(["cl.exe","/nologo","/std:c++17","/MD","/EHsc","/permissive-","/W4","/WX","/I"+str(work),work/"portkit_consumer.cpp","/Fe:"+str(consumer)],env,work)
 cpp_sha=sha(consumer);dll_sha=sha(dll);header_sha=sha(hdr)
 proof,out,err=obs.run_observed(consumer,[dll],work,env,0x8664,0x8664,timeout=300);need(proof["rc"]==0 and proof["actual_image_matches"] and proof["process_executed"] and proof["architecture"]["route"]=="windows-x64-native-host" and proof["image"]["sha256"]==cpp_sha and out.decode("utf-8","strict").splitlines()==["C++17 consumer: 21450 checked register calls"],"C++ receipt")
 need(err.decode("utf-8","strict").splitlines()==["consumer:start","consumer:loaded","consumer:resolved","consumer:entered","consumer:first-vectors","consumer:all-vectors","consumer:left"],"C++ milestones")
 need(sha(consumer)==cpp_sha and sha(dll)==dll_sha and sha(hdr)==header_sha,"product changed")
 check_pins();print(json.dumps({"scope":"native Windows x64 Portkit synthetic integer component only","fixture_ref":"a76f497f1016a49bcf3b60b63d4b799ded360f9c","checkout_commit":os.environ.get("GITHUB_SHA"),"compiler":profile["expected_upstream_banner"],"archive":profile["profile"]["archive_sha256"],"store":profile["store"],"suite_each":10,"suite_runs":3,"native":result,"cpp":21450,"consumer_sha256":sha(consumer),"header_sha256":sha(hdr),"smoke_sha256":sha(smoke),"release":False},sort_keys=True))
if __name__=="__main__":
 if len(sys.argv)==3 and sys.argv[1]=="--worker":worker(Path(sys.argv[2]).resolve())
 else:main()
