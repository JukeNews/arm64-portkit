// Optional differential consumer for the generated Blood API. Build only with the
// exact self-built component.h, the original portkit header and the matching DLL.
#include "component.h"
#include "abi_mask.hpp"
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <filesystem>
#include <stdexcept>
#include <string>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <dlfcn.h>
#endif

struct Library {
#ifdef _WIN32
  HMODULE lib;
  explicit Library(const std::filesystem::path& path)
    : lib(LoadLibraryExW(path.c_str(), nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)) {
      if(!lib)throw std::runtime_error("open failed win32="+std::to_string(GetLastError()));
    }
  // The embedding profile is a process-lifetime runtime, not a hot-unload test.
  // Its Windows TLS/CRT state must still be available through process shutdown.
  ~Library()=default;
  template<class F> F get(const char* name) const {
    auto symbol=GetProcAddress(lib,name);if(!symbol)throw std::runtime_error("missing public symbol");
    F typed{};static_assert(sizeof(typed)==sizeof(symbol),"incompatible Windows function pointer ABI");
    std::memcpy(&typed,&symbol,sizeof(typed));return typed;
  }
#else
  void* lib;
  explicit Library(const std::filesystem::path& path) : lib(dlopen(path.c_str(),RTLD_LOCAL|RTLD_NOW)) {}
  ~Library(){if(lib)dlclose(lib);}
  template<class F> F get(const char* name) const {
    void* symbol=dlsym(lib,name);if(!symbol)throw std::runtime_error("missing public symbol");
    return reinterpret_cast<F>(symbol);
  }
#endif
  Library(const Library&)=delete;
  Library& operator=(const Library&)=delete;
};

static void milestone(const char* s){
#ifdef _WIN32
  std::fputs(s,stderr);std::fputc('\n',stderr);std::fflush(stderr);
#else
  (void)s;
#endif
}
int main(int argc,char** argv) {
  milestone("consumer:start");
  if(argc!=2){std::fputs("expected exact self-built library path\n",stderr);return 2;}
  try {
    Library owner(std::filesystem::canonical(argv[1]));if(!owner.lib)throw std::runtime_error("open failed");
    milestone("consumer:loaded");
#define LOAD(name) auto name##_fn=owner.get<decltype(&name)>(#name)
    LOAD(blood_thread_enter); LOAD(blood_thread_leave); LOAD(blood_last_trap_code);
    LOAD(portkit_register_bool_v1); LOAD(portkit_register_u8_v1); LOAD(portkit_register_u16_v1);
    LOAD(portkit_register_u32_v1); LOAD(portkit_register_u64_v1);
#undef LOAD
    milestone("consumer:resolved");
    if(blood_thread_enter_fn()!=0)throw std::runtime_error("registration failed");
    milestone("consumer:entered");
    struct Scope {decltype(blood_thread_leave_fn) leave;~Scope(){leave();milestone("consumer:left");}} scope{blood_thread_leave_fn};
    std::uint64_t checked=0;
    auto vector=[&](std::uint64_t x) {
      auto check=[&](std::uint64_t observed,std::uint64_t expected) {
        if(blood_last_trap_code_fn()!=0 || observed!=expected)throw std::runtime_error("C++/Blood register mismatch or trap");
        ++checked;
      };
      using portkit::arm64::narrow_register;
      check(portkit_register_bool_v1_fn(x),narrow_register<bool>(x));
      check(portkit_register_u8_v1_fn(x),narrow_register<std::uint8_t>(x));
      check(portkit_register_u16_v1_fn(x),narrow_register<std::uint16_t>(x));
      check(portkit_register_u32_v1_fn(x),narrow_register<std::uint32_t>(x));
      check(portkit_register_u64_v1_fn(x),narrow_register<std::uint64_t>(x));
    };
    vector(0);vector(UINT64_MAX);milestone("consumer:first-vectors");
    for(unsigned bit=0;bit<64;++bit){const auto edge=std::uint64_t{1}<<bit;vector(edge-1);vector(edge);vector(edge+1);}
    // Deterministic coverage of mixed high/low bits, not a randomness or speed test.
    std::uint64_t state=29;
    for(int i=0;i<4096;++i){state=state*UINT64_C(6364136223846793005)+UINT64_C(1442695040888963407);vector(state);}
    milestone("consumer:all-vectors");
    if(checked!=21450)throw std::runtime_error("incomplete consumer test");
    std::puts("C++17 consumer: 21450 checked register calls");return 0;
  } catch(const std::exception& e) {std::fprintf(stderr,"consumer failed: %s\n",e.what());return 1;}
}
