#pragma once
#include <atomic>
#include <cstdint>
#include <mutex>

namespace portkit::arm64 {
class exclusive_monitor {
  // C++17 fallback: all raw operations across monitor instances share a lock.
  inline static std::mutex raw_lock_;
 public:
  std::uint64_t loadExclusive(std::uint64_t& value) noexcept {
    address_ = &value;
#if defined(__GNUC__) || defined(__clang__)
    observed_ = __atomic_load_n(&value, __ATOMIC_ACQUIRE);
#elif defined(__cpp_lib_atomic_ref)
    observed_ = std::atomic_ref<std::uint64_t>(value).load(std::memory_order_acquire);
#else
    std::lock_guard<std::mutex> lock(raw_lock_);
    observed_ = value;
#endif
    return observed_;
  }
  std::uint32_t storeExclusive(std::uint64_t& value, std::uint64_t next) noexcept {
    if (address_ != &value) return 1;
    auto expected = observed_;
#if defined(__GNUC__) || defined(__clang__)
    const bool exchanged = __atomic_compare_exchange_n(&value, &expected, next, false,
                                                       __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
#elif defined(__cpp_lib_atomic_ref)
    const bool exchanged = std::atomic_ref<std::uint64_t>(value).compare_exchange_strong(
        expected, next, std::memory_order_acq_rel, std::memory_order_acquire);
#else
    std::lock_guard<std::mutex> lock(raw_lock_);
    const bool exchanged = value == expected ? (value = next, true) : false;
#endif
    address_ = nullptr;
    return exchanged ? 0u : 1u;
  }
  void clearExclusive() noexcept { address_ = nullptr; }

  std::uint64_t load_exclusive(const std::atomic<std::uint64_t>& value) {
    address_ = &value;
    observed_ = value.load(std::memory_order_acquire);
    return observed_;
  }
  std::uint64_t load_exclusive(std::uint64_t& value) noexcept { return loadExclusive(value); }
  std::uint32_t store_exclusive(std::atomic<std::uint64_t>& value, std::uint64_t next) {
    if (address_ != &value) return 1;
    auto expected = observed_;
    const bool exchanged = value.compare_exchange_strong(expected, next,
        std::memory_order_acq_rel, std::memory_order_acquire);
    address_ = nullptr;
    return exchanged ? 0u : 1u;
  }
  std::uint32_t store_exclusive(std::uint64_t& value, std::uint64_t next) noexcept {
    return storeExclusive(value, next);
  }
  void clear_exclusive() noexcept { address_ = nullptr; }
 private:
  const void* address_ = nullptr;
  std::uint64_t observed_ = 0;
};
}  // namespace portkit::arm64

