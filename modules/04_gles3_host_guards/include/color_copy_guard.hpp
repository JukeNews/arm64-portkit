#pragma once
#include <cstdint>

namespace portkit::gles_guard {
struct framebuffer_copy {
  std::uint32_t source = 0;
  std::uint32_t destination = 0;
  std::uint32_t width = 0;
  std::uint32_t height = 0;
  bool resolve_msaa = false;
  bool hdr_to_rgba8 = false;
};
template <typename Save, typename Restore, typename Resolve, typename Blit>
void copy_isolated(const framebuffer_copy& copy, Save save, Restore restore,
                   Resolve resolve, Blit blit) {
  // Restore must not throw, including when unwinding a failed resolve or blit.
  struct scope_restore {
    Restore& action;
    ~scope_restore() noexcept { action(); }
  };
  save();
  scope_restore on_exit{restore};
  if (copy.resolve_msaa) resolve(copy.source, copy.destination, copy.width, copy.height);
  blit(copy.source, copy.destination, copy.width, copy.height, copy.hdr_to_rgba8);
}
}  // namespace portkit::gles_guard

