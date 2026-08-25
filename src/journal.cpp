#include "journal.h"

#include <cstring>

#include "fs.h"

#if defined(_WIN32)
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>
#endif

namespace fuzz {
namespace {

constexpr size_t kHeaderBytes = 8;
constexpr uint32_t kMagic = 0x4a505546;

}

InputJournal::~InputJournal() {
  Close();
}

bool InputJournal::Open(const std::string& path, size_t capacity) {
  Close();
  path_ = path;
  capacity_ = capacity + kHeaderBytes;
#if defined(_WIN32)
  HANDLE file = CreateFileA(path.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (file == INVALID_HANDLE_VALUE) {
    return false;
  }
  HANDLE mapping =
      CreateFileMappingA(file, nullptr, PAGE_READWRITE, 0, static_cast<DWORD>(capacity_), nullptr);
  if (mapping == nullptr) {
    CloseHandle(file);
    return false;
  }
  void* view = MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, capacity_);
  if (view == nullptr) {
    CloseHandle(mapping);
    CloseHandle(file);
    return false;
  }
  file_ = file;
  mapping_ = mapping;
  view_ = static_cast<uint8_t*>(view);
#else
  const int descriptor = open(path.c_str(), O_RDWR | O_CREAT | O_TRUNC, 0644);
  if (descriptor < 0) {
    return false;
  }
  if (ftruncate(descriptor, static_cast<off_t>(capacity_)) != 0) {
    close(descriptor);
    return false;
  }
  void* view = mmap(nullptr, capacity_, PROT_READ | PROT_WRITE, MAP_SHARED, descriptor, 0);
  if (view == MAP_FAILED) {
    close(descriptor);
    return false;
  }
  descriptor_ = descriptor;
  view_ = static_cast<uint8_t*>(view);
#endif
  Clear();
  return true;
}

void InputJournal::Record(const uint8_t* data, size_t size) {
  if (view_ == nullptr) {
    return;
  }
  const size_t room = capacity_ - kHeaderBytes;
  const uint32_t length = static_cast<uint32_t>(size < room ? size : room);
  uint32_t zero = 0;
  std::memcpy(view_ + 4, &zero, sizeof(zero));
  std::memcpy(view_ + kHeaderBytes, data, length);
  std::memcpy(view_, &kMagic, sizeof(kMagic));
  std::memcpy(view_ + 4, &length, sizeof(length));
}

void InputJournal::Clear() {
  if (view_ == nullptr) {
    return;
  }
  std::memset(view_, 0, kHeaderBytes);
}

void InputJournal::Close() {
  if (view_ == nullptr) {
    return;
  }
#if defined(_WIN32)
  UnmapViewOfFile(view_);
  if (mapping_ != nullptr) {
    CloseHandle(static_cast<HANDLE>(mapping_));
    mapping_ = nullptr;
  }
  if (file_ != nullptr) {
    CloseHandle(static_cast<HANDLE>(file_));
    file_ = nullptr;
  }
#else
  munmap(view_, capacity_);
  if (descriptor_ >= 0) {
    close(descriptor_);
    descriptor_ = -1;
  }
#endif
  view_ = nullptr;
}

bool InputJournal::Recover(const std::string& path, size_t capacity, Bytes* out) {
  Bytes raw;
  if (!ReadFileBytes(path, &raw) || raw.size() < kHeaderBytes) {
    return false;
  }
  uint32_t magic = 0;
  uint32_t length = 0;
  std::memcpy(&magic, raw.data(), sizeof(magic));
  std::memcpy(&length, raw.data() + 4, sizeof(length));
  if (magic != kMagic || length == 0 || length > capacity) {
    return false;
  }
  if (raw.size() < kHeaderBytes + length) {
    return false;
  }
  out->assign(raw.begin() + kHeaderBytes, raw.begin() + kHeaderBytes + length);
  return true;
}

}
