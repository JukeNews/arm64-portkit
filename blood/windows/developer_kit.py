"""Build and verify a small optional Windows x64 developer SDK; no compiler/SDK binaries."""
from __future__ import annotations
import argparse, ctypes, hashlib, json, os, random, re, stat, struct, subprocess, sys, tempfile, zipfile
from pathlib import Path
from pe_probe import X64, ARM64, inspect, classify, query_process
from win_observe import run_observed
from stage_archive import PINS, sha_file
VERSION="0.0.28"
MEMBERS=("component.dll","component.h","LICENSE","BLOOD-LICENSE.txt","THIRD-PARTY-NOTICES.md","UNICODE-LICENSE.txt","README.md","MANIFEST.json")
NOTICE_PAIRS={"BLOOD-LICENSE.txt":"LICENSE","THIRD-PARTY-NOTICES.md":"THIRD-PARTY-NOTICES.md","UNICODE-LICENSE.txt":"UNICODE-LICENSE.txt"}
SYMBOLS={"buildforge_page":["buildforge_pt_load_mask_v1"],
         "portkit_register":["portkit_register_"+n+"_v1" for n in ("bool","u8","u16","u32","u64")]}
CORE=["blood_thread_enter","blood_thread_leave","blood_last_trap_code"]
# Imported OS/CRT modules only; don't redistribute SDK/CRT/toolchain files.
SYSTEM={"kernel32.dll","kernelbase.dll","ntdll.dll","advapi32.dll","bcrypt.dll","bcryptprimitives.dll","ws2_32.dll",
        "synchronization.dll","msvcrt.dll","ucrtbase.dll","vcruntime140.dll","vcruntime140_1.dll","msvcp140.dll",
        "user32.dll","ole32.dll","oleaut32.dll","shell32.dll","psapi.dll","secur32.dll","crypt32.dll","dbghelp.dll",
        "userenv.dll","winmm.dll","shlwapi.dll","version.dll","iphlpapi.dll","normaliz.dll"}
def need(ok,msg):
    if not ok:raise ValueError(msg)
def sha(data):return hashlib.sha256(data).hexdigest()
def write_json(path,data):
    with path.open("x",encoding="utf-8") as f:f.write(json.dumps(data,indent=2,sort_keys=True)+"\n")

def pe_dependencies(data):
    """Bounded file-backed PE import/delay-import/export names, not a dynamic loader."""
    def take(o,n):
        need(type(o) is int and type(n) is int and 0<=o<=len(data) and 0<=n<=len(data)-o,"PE extent")
        return data[o:o+n]
    def u16(o):return struct.unpack("<H",take(o,2))[0]
    def u32(o):return struct.unpack("<I",take(o,4))[0]
    need(take(0,2)==b"MZ","DOS signature")
    pe=u32(60);need(take(pe,4)==b"PE\0\0","PE signature")
    n=u16(pe+6);opt=pe+24;length=u16(pe+20)
    need(1<=n<=96 and length>=112 and u16(opt)==0x20b,"expected PE32+")
    ndirs=u32(opt+108);need(ndirs<=16 and 112+8*ndirs<=length,"PE directory count")
    sec=opt+length;sections=[]
    for i in range(n):
        o=sec+40*i;take(o,40)
        va=u32(o+12);raw_len=u32(o+16);raw=u32(o+20);take(raw,raw_len)
        sections.append((va,raw_len,raw))
    def rva(addr,count):
        matches=[raw+addr-va for va,s,raw in sections if va<=addr and count<=s-(addr-va)]
        need(len(matches)==1,"unmapped or ambiguous PE RVA")
        take(matches[0],count)
        return matches[0]
    def string(addr):
        o=rva(addr,1)
        for size in range(1,513):
            # Enforce full string within a unique file-backed section.
            need(rva(addr,size)==o,"PE string mapping")
            b=take(o+size-1,1)
            if b==b"\0":
                s=take(o,size-1)
                need(bool(s) and all(32<x<127 for x in s),"invalid PE ASCII name")
                return s.decode("ascii")
        raise ValueError("unterminated PE name")
    def directory(idx):
        if ndirs<=idx:return None
        a=u32(opt+112+idx*8);s=u32(opt+116+idx*8)
        need(bool(a)==bool(s),"partial PE directory")
        return (rva(a,s),s) if a else None
    def imports(idx,width,name_offset,delay=False):
        table=directory(idx)
        if table is None:return []
        o,size=table;need(width<=size<=width*4096,"invalid import directory size")
        names=[]
        for k in range(size//width):
            row=take(o+width*k,width)
            if not any(row):return sorted(set(names))
            if delay:need(u32(o+width*k)==1,"unsupported delay import VA")
            s=string(u32(o+width*k+name_offset)).lower()
            need(re.fullmatch(r"[a-z0-9._-]+\.dll",s) is not None,"invalid import module basename")
            need(s in SYSTEM or (re.fullmatch(r"(api|ext)-ms-win-[a-z0-9-]+\.dll",s) is not None),"unapproved direct dependency "+s)
            names.append(s)
        raise ValueError("unterminated import directory")
    exp=directory(0);need(exp is not None and exp[1]>=40,"missing export table")
    eo,_=exp;nn=u32(eo+24);need(1<=nn<=4096,"invalid export count")
    ptr=rva(u32(eo+32),4*nn)
    exports=sorted(string(u32(ptr+4*i)) for i in range(nn))
    need(len(exports)==len(set(exports)),"duplicate export")
    return {"direct_imports":imports(1,20,12),"delay_imports":imports(13,32,4,True),"export_names":exports,
            "scope":"file-backed direct and delay imports only; dynamic/transitive dependencies not certified"}

def docs(kind):
    api="int32_t buildforge_pt_load_mask_v1(uint64_t extent, start, vaddr, filesz, memsz, alignment)" if kind=="buildforge_page" else ", ".join(SYMBOLS[kind])+" (uint64_t input/output)"
    return ("# Optional Blood 0.0.28 Windows x64 developer component\n\n"
            "This is not a full-app release, installer, native ARM64 library, or mandatory dependency. "
            "It is a temporary unsigned developer kit, built from the tested source. Check the matching CI proof "
            "and the manifest's file hashes before use. Never load an arbitrary DLL from untrusted sources.\n\n"
            "Use component.h for the generated ABI and the absolute path to component.dll. "
            "No Blood compiler, SDK or import library is bundled. Use explicit dynamic loading: "
            "on C/C++ use LoadLibraryExW with LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32 and GetProcAddress; "
            "a 64-bit x64 Python host can use ctypes.CDLL(path, winmode=0x900). "
            "A native ARM64 caller cannot load this x64 DLL; ARM64 Windows x64 compatibility requires an x64 process. "
            "System/CRT dependencies must already be available; see MANIFEST.json direct import names.\n\n"
            "Each calling thread must call blood_thread_enter() and check success, "
            "check blood_last_trap_code() immediately after every call, and call blood_thread_leave() before thread exit. "
            "Keep the library handle alive until normal process termination. Do not FreeLibrary, unload, reload, "
            "or mix this runtime with a second Blood library in the same process; these are unqualified. "
            "A trap is an error, not a legitimate result.\n\n"
            "API: "+api+". See the actual generated header for declarations. "
            "BuildForge caller remains responsible for ELF header/table/architecture/file checks; portkit keeps its original C++ implementation. "
            "No whole-app performance, Android, signing, or native ARM64 claim.\n\n"
            "Project LICENSE and complete upstream Blood/third-party/Unicode notices are preserved; "
            "the upstream notices are retained conservatively without claiming every listed work is linked into this DLL.\n").encode()

def package(project,d,toolroot,result,out,commit,source_base):
    kind=result["component"]
    need(result["windows_native_verified"] is True and result["windows_program_executed"] is True,"kit requires actual native x64 proof")
    need(re.fullmatch(r"[0-9a-f]{40}",commit) and re.fullmatch(r"[0-9a-f]{40}",source_base),"missing source/build identity")
    need(not out.exists() and not out.resolve().is_relative_to(project.resolve()),"kit output must be fresh and external")
    dll=d/"component.dll";header=d/"component.h"
    pe=inspect(dll);deps=pe_dependencies(dll.read_bytes())
    classify(X64,0,pe,expected_machine=X64,expected_role="dll")
    need(pe["sha256"]==result["dll_pe"]["sha256"] and sha_file(header)==result["ffi_header_sha256"],"built binary/header identity mismatch")
    need(set(CORE+SYMBOLS[kind])<=set(deps["export_names"]),"required public exports absent")
    payload={"component.dll":dll.read_bytes(),"component.h":header.read_bytes(),"LICENSE":(project/"LICENSE").read_bytes(),"README.md":docs(kind)}
    for n,origin in NOTICE_PAIRS.items():
        b=(toolroot/origin).read_bytes()
        need(sha(b)==PINS["versions"][VERSION]["notices"][origin],"upstream notice pin mismatch")
        payload[n]=b
    m={"schema":1,"component":kind,"version":VERSION,"target":"windows-x64","build_commit":commit,"green_source_base":source_base,
       "source_sha256":result["source_sha256"],"compiler_archive_sha256":PINS["versions"][VERSION]["archive_sha256"],
       "compiler_sha256":PINS["versions"][VERSION]["exe"]["bin/blood.exe"]["sha256"],"compiler_banner":result["blood_banner"],
       "pe":pe,"dependencies":deps,"process_lifetime_only":True,"native_arm64_qualified":False,
       "native_build_proof":{"vm_suites":result["vm_suites_passed"],"dll_calls":result["dll_proof"]["native_dll_calls"]},
       "files":{n:{"bytes":len(b),"sha256":sha(b)} for n,b in payload.items()}}
    payload["MANIFEST.json"]=(json.dumps(m,indent=2,sort_keys=True)+"\n").encode()
    with zipfile.ZipFile(out,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for n in MEMBERS:
            info=zipfile.ZipInfo(n,(1980,1,1,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED;info.external_attr=0o100644<<16
            z.writestr(info,payload[n],compresslevel=9)
    return {"kit_sha256":sha_file(out),"dll_sha256":pe["sha256"],"header_sha256":sha_file(header),"dependencies":deps}

def read_kit(archive,project,expected_commit,expected_base,expected_sha=None):
    need(archive.is_file() and 0<archive.stat().st_size<64*1024*1024,"kit size")
    if expected_sha is not None:need(sha_file(archive)==expected_sha,"kit transport SHA mismatch")
    with zipfile.ZipFile(archive) as z:
        infos=z.infolist()
        need(len(infos)==len(MEMBERS) and {x.filename for x in infos}==set(MEMBERS),"kit membership mismatch")
        need(all(stat.S_IFMT(x.external_attr>>16) in (0,stat.S_IFREG) and not x.is_dir() for x in infos),"kit contains nonordinary member")
        need(sum(x.file_size for x in infos)<100*1024*1024,"kit expanded size")
        payload={x.filename:z.read(x) for x in infos}
    m=json.loads(payload["MANIFEST.json"])
    need(type(m["schema"]) is int and m["schema"]==1 and m["version"]==VERSION and m["target"]=="windows-x64","kit version or ABI")
    need(m["build_commit"]==expected_commit and m["green_source_base"]==expected_base,"kit commit provenance mismatch")
    need(m["native_arm64_qualified"] is False and m["process_lifetime_only"] is True,"kit lifetime/architecture claim")
    need(m["compiler_archive_sha256"]==PINS["versions"][VERSION]["archive_sha256"] and m["compiler_sha256"]==PINS["versions"][VERSION]["exe"]["bin/blood.exe"]["sha256"],"kit compiler identity")
    need(set(m["files"])==set(MEMBERS)-{"MANIFEST.json"},"kit manifest coverage")
    for n,row in m["files"].items():
        need(type(row["bytes"]) is int and row["bytes"]==len(payload[n]) and row["sha256"]==sha(payload[n]),"kit member identity mismatch: "+n)
    lock=json.loads((project/"toolchain.lock.json").read_text(encoding="utf-8"))
    need(m["component"]==lock["component"],"kit component mismatch")
    kind=m["component"];names={"LICENSE","README.md","package.blood","main.blood","tests.blood","toolchain.lock.json","ci_release.py","policy.blood" if kind=="buildforge_page" else "abi.blood"}
    need(set(m["source_sha256"])==names and all(sha_file(project/n)==m["source_sha256"][n] for n in names),"kit source provenance mismatch")
    need(payload["LICENSE"]==(project/"LICENSE").read_bytes() and payload["README.md"]==docs(kind),"project license or usage guide mismatch")
    for n,origin in NOTICE_PAIRS.items():
        need(sha(payload[n])==PINS["versions"][VERSION]["notices"][origin],"kit notice pin mismatch")
    deps=pe_dependencies(payload["component.dll"])
    need(m["dependencies"]==deps and m["pe"]["sha256"]==sha(payload["component.dll"]) and set(CORE+SYMBOLS[kind])<=set(deps["export_names"]),"PE deps/exports identity")
    h=payload["component.h"].decode("utf-8")
    need(all(re.search(r"\b"+re.escape(n)+r"\s*\(",h) for n in CORE+SYMBOLS[kind]),"generated header missing declaration")
    return payload,m

def route(host):
    return "windows-x64-native-host" if host==X64 else "windows-x64-on-arm64-compatibility"

def capture_host(expected_host):
    need(os.name=="nt" and struct.calcsize("P")==8,"requires Windows 64-bit x64 Python")
    p=query_process();pe=inspect(p["image_path"])
    need(p["host_machine"]==expected_host,"actual host differs from qualification")
    need(classify(p["host_machine"],p["reported_process_machine"],pe,expected_machine=X64,expected_role="exe")["route"]==route(expected_host),"actual caller ABI differs")
    return p,pe

_PROCESS_LIBRARY=None
def independently_call(d,kind,expected_host):
    global _PROCESS_LIBRARY
    p,caller=capture_host(expected_host);dll=d/"component.dll";pe=inspect(dll)
    need(classify(p["host_machine"],p["reported_process_machine"],pe,expected_machine=X64,expected_role="dll")["route"]==route(expected_host),"extracted DLL ABI mismatch")
    _PROCESS_LIBRARY=ctypes.CDLL(str(dll.resolve(strict=True)),winmode=0x900) # absolute DLL; no current directory or arbitrary PATH dependency
    lib=_PROCESS_LIBRARY
    lib.blood_thread_enter.argtypes=[];lib.blood_thread_enter.restype=ctypes.c_int32
    lib.blood_thread_leave.argtypes=[];lib.blood_thread_leave.restype=None
    lib.blood_last_trap_code.argtypes=[];lib.blood_last_trap_code.restype=ctypes.c_int32
    need(lib.blood_thread_enter()==0,"registration failed")
    count=0;classes=set();maxu=(1<<64)-1;rng=random.Random(0xB100D)
    try:
        if kind=="buildforge_page":
            fn=lib.buildforge_pt_load_mask_v1;fn.argtypes=[ctypes.c_uint64]*6;fn.restype=ctypes.c_int32
            edge=[(512,0,0,1,1,1),(512,0,0,1,1,4096),(512,0,0,1,1,16384),(0,1,0,0,0,1),
                  (maxu,maxu,maxu,0,1,1),(maxu,maxu,maxu,0,2,1),(512,0,1,2,2,4096)]
            vals=[0,1,2,3,4,4095,4096,4097,16383,16384,16385,maxu-1,maxu]
            for _ in range(2048):
                edge.append(tuple(rng.choice(vals) if rng.randrange(2) else rng.getrandbits(64) for _ in range(6)))
            for extent,start,va,fs,ms,align in edge:
                invalid=fs>ms or start+fs>extent or va+ms>1<<64 or (align>1 and (align.bit_count()!=1 or (start-va)%align!=0))
                want=-1 if invalid else 3 if align>=16384 else 1 if align>=4096 else 0
                got=fn(extent,start,va,fs,ms,align);need(lib.blood_last_trap_code()==0 and got==want,"extracted ELF scalar differs from Python integer oracle")
                count+=1;classes.add(got)
            need(classes=={-1,0,1,3} and count==2055,"incomplete independent ELF vectors")
        else:
            funcs=[]
            for label,bits in zip(("bool","u8","u16","u32","u64"),(1,8,16,32,64)):
                fn=getattr(lib,"portkit_register_"+label+"_v1");fn.argtypes=[ctypes.c_uint64];fn.restype=ctypes.c_uint64
                funcs.append((fn,1<<bits))
            edge=[0,maxu]+[x for b in range(64) for x in ((1<<b)-1,1<<b,(1<<b)+1)]
            edge.extend(rng.getrandbits(64) for _ in range(2048))
            for x in edge:
                for fn,mod in funcs:
                    got=fn(x);need(lib.blood_last_trap_code()==0 and got==x%mod,"extracted register differs from independent modulo oracle")
                    count+=1
            need(count==11210,"incomplete independent register vectors")
    finally:lib.blood_thread_leave()
    # Keep the handle resident: no FreeLibrary/_ctypes.FreeLibrary, no reload.
    print(json.dumps({"cases":count,"caller_sha256":caller["sha256"],"dll_sha256":pe["sha256"],"route":route(expected_host),"process_lifetime_only":True},sort_keys=True))

def packaging_negatives(archive,project,commit,base,work,payload):
    # Only tampered copies are tested, never loaded/executed.
    def reject(rows,index):
        path=work/("bad-"+str(index)+".zip")
        with zipfile.ZipFile(path,"x",compression=zipfile.ZIP_DEFLATED) as z:
            for name,b in rows.items():z.writestr(name,b)
        try:read_kit(path,project,commit,base)
        except (ValueError,KeyError,zipfile.BadZipFile):pass
        else:raise ValueError("malformed kit accepted")
    for i,(n,b) in enumerate([("component.dll",payload["component.dll"]+b"\0"),("component.h",payload["component.h"]+b"\n"),
        ("EXTRA.exe",b"not an executable"),("BLOOD-LICENSE.txt",b"fake notice")]):
        altered=payload.copy();altered[n]=b;reject(altered,i)
    missing=payload.copy();del missing["LICENSE"];reject(missing,4)
    try:read_kit(archive,project,"0"*40,base)
    except ValueError:pass
    else:raise ValueError("incorrect build commit accepted")
    try:read_kit(archive,project,commit,base,expected_sha="0"*64)
    except ValueError:pass
    else:raise ValueError("wrong transport digest accepted")
    return 7

def verify(args):
    from ci_windows import owned_job_directory, msvc_environment, isolated_sdk_env
    expected_host=X64 if args.mode=="native" else ARM64
    _,caller=capture_host(expected_host)
    payload,m=read_kit(args.archive,args.project,args.commit,args.source_base,args.sha256)
    with owned_job_directory() as root:
        work=Path(root);extracted=work/"kit";extracted.mkdir();runtime=work/"process";runtime.mkdir()
        for n,b in payload.items():
            with (extracted/n).open("xb") as f:f.write(b)
        dll=extracted/"component.dll";pe=inspect(dll)
        need(pe==m["pe"],"extracted DLL/header fingerprint mismatch")
        classify(expected_host,0,pe,expected_machine=X64,expected_role="dll")
        negatives=packaging_negatives(args.archive,args.project,args.commit,args.source_base,work,payload)
        # Fresh Python subprocesses do not inherit compiler/SDK PATH, HOME, tokens or unrelated settings.
        env={k.upper():v for k,v in os.environ.items() if k.upper() in ("SYSTEMROOT","WINDIR","COMSPEC","SYSTEMDRIVE")}
        need("SYSTEMROOT" in env,"Windows root absent")
        env.update({"PATH":str(Path(env["SYSTEMROOT"])/"System32"),"TEMP":str(runtime),"TMP":str(runtime),
                    "USERPROFILE":str(runtime),"HOME":str(runtime),"APPDATA":str(runtime),"LOCALAPPDATA":str(runtime)})
        proofs=[]
        for _ in range(2): # two independent process lifetimes, same exact extracted bytes
            obs,out,err=run_observed(sys.executable,["-B",Path(__file__).resolve(),"--worker",extracted,m["component"],str(expected_host)],work,env,expected_host,X64)
            need(obs["rc"]==0 and obs["process_executed"] and obs["actual_image_matches"] and obs["architecture"]["route"]==route(expected_host),"extracted DLL worker failed")
            d=json.loads(out);count=2055 if m["component"]=="buildforge_page" else 11210
            need(d["cases"]==count and d["dll_sha256"]==pe["sha256"] and d["caller_sha256"]==obs["image"]["sha256"] and d["route"]==route(expected_host),"independent ABI result mismatch")
            proofs.append({"process":obs,"results":d})
        # Compile the generated header as a real consumer. MSVC is only a CI test dependency, never shipped.
        sdk,_=msvc_environment(work,expected_host)
        sdk.update({k:v for k,v in env.items() if k!="PATH"})
        cc=__import__("shutil").which("cl.exe",path=sdk["PATH"]);need(bool(cc),"MSVC required for header consumer")
        cpp=work/"header-consumer.exe"
        if m["component"]=="portkit_register":
            probe=args.project/"portkit_consumer.cpp";inc=[args.project.parent/"modules/02_arm64_recomp_rt/include"]
            expected="C++17 consumer: 21450 checked register calls";cpp_cases=21450
        else:
            probe=Path(__file__).with_name("kit_header_probe.cpp");inc=[];expected="Header consumer: 7 checked ELF calls";cpp_cases=7
        r=subprocess.run([cc,"/nologo","/std:c++17","/MD","/EHsc","/permissive-","/W4","/WX","/I"+str(extracted),*["/I"+str(p) for p in inc],str(probe),"/Fe:"+str(cpp)],cwd=work,env=sdk,capture_output=True,timeout=180)
        need(r.returncode==0,"generated header C++17 consumer compile failed")
        cpp_obs,cpp_out,cpp_err=run_observed(cpp,[dll],work,env,expected_host,X64)
        need(cpp_obs["rc"]==0 and cpp_obs["process_executed"] and cpp_obs["actual_image_matches"] and cpp_obs["architecture"]["route"]==route(expected_host),"extracted C++ header consumer failed")
        need(cpp_out.decode("utf-8").strip()==expected,"header consumer output mismatch")
        need(all((extracted/n).read_bytes()==b for n,b in payload.items()),"extracted kit changed")
        result={"mode":route(expected_host),"actual_host_machine":expected_host,"kit_sha256":sha_file(args.archive),"dll_sha256":pe["sha256"],
                "header_sha256":sha_file(extracted/"component.h"),"build_commit":args.commit,"green_source_base":args.source_base,
                "component":m["component"],"native_arm64_qualified":False,"process_lifetime_only":True,"independent_workers":proofs,
                "cpp17_header_consumer":cpp_obs,"cpp17_checked_calls":cpp_cases,"dependencies":m["dependencies"],"negative_controls":negatives}
    write_json(args.receipt,result)

def main():
    if len(sys.argv)>1 and sys.argv[1]=="--worker":
        need(len(sys.argv)==5,"bad worker args");independently_call(Path(sys.argv[2]),sys.argv[3],int(sys.argv[4]));return
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True);p.add_argument("--project",type=Path,required=True)
    p.add_argument("--commit",required=True);p.add_argument("--source-base",required=True);p.add_argument("--sha256",required=True)
    p.add_argument("--receipt",type=Path,required=True);p.add_argument("--mode",choices=("native","arm-compat"),required=True)
    args=p.parse_args();args.project=args.project.resolve();args.archive=args.archive.resolve()
    need(re.fullmatch(r"[0-9a-f]{64}",args.sha256) is not None and not args.receipt.exists(),"invalid digest or existing receipt")
    verify(args)
if __name__=="__main__":main()
