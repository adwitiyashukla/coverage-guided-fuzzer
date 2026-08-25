#include "fs.h"

#include <algorithm>
#include <filesystem>
#include <fstream>

#include "hash.h"

namespace fuzz {

bool ReadFileBytes(const std::string& path, Bytes* out) {
  std::ifstream file(path, std::ios::binary);
  if (!file.is_open()) {
    return false;
  }
  file.seekg(0, std::ios::end);
  const std::streamoff size = file.tellg();
  if (size < 0) {
    return false;
  }
  file.seekg(0, std::ios::beg);
  out->resize(static_cast<size_t>(size));
  if (size > 0) {
    file.read(reinterpret_cast<char*>(out->data()), size);
  }
  return file.good() || file.eof();
}

bool WriteFileBytes(const std::string& path, const Bytes& data) {
  std::ofstream file(path, std::ios::binary | std::ios::trunc);
  if (!file.is_open()) {
    return false;
  }
  if (!data.empty()) {
    file.write(reinterpret_cast<const char*>(data.data()),
               static_cast<std::streamsize>(data.size()));
  }
  return file.good();
}

bool WriteFileText(const std::string& path, const std::string& text) {
  std::ofstream file(path, std::ios::trunc);
  if (!file.is_open()) {
    return false;
  }
  file << text;
  return file.good();
}

bool AppendFileText(const std::string& path, const std::string& text) {
  std::ofstream file(path, std::ios::app);
  if (!file.is_open()) {
    return false;
  }
  file << text;
  return file.good();
}

bool EnsureDirectory(const std::string& path) {
  std::error_code error;
  if (std::filesystem::exists(path, error)) {
    return std::filesystem::is_directory(path, error);
  }
  return std::filesystem::create_directories(path, error);
}

bool PathExists(const std::string& path) {
  std::error_code error;
  return std::filesystem::exists(path, error);
}

bool IsDirectory(const std::string& path) {
  std::error_code error;
  return std::filesystem::is_directory(path, error);
}

std::vector<std::string> ListFilesSorted(const std::string& directory) {
  std::vector<std::string> names;
  std::error_code error;
  if (!std::filesystem::is_directory(directory, error)) {
    return names;
  }
  for (const auto& entry : std::filesystem::directory_iterator(directory, error)) {
    if (entry.is_regular_file(error)) {
      names.push_back(entry.path().string());
    }
  }
  std::sort(names.begin(), names.end());
  return names;
}

std::string JoinPath(const std::string& directory, const std::string& name) {
  std::filesystem::path path(directory);
  path /= name;
  return path.string();
}

std::string BaseName(const std::string& path) {
  return std::filesystem::path(path).filename().string();
}

std::string HexDigest(const Bytes& data) {
  const uint64_t digest = HashBytes(data.data(), data.size(), 0x1f2e3d4cULL);
  static const char kDigits[] = "0123456789abcdef";
  std::string out(16, '0');
  for (int i = 0; i < 16; ++i) {
    out[15 - i] = kDigits[(digest >> (4 * i)) & 0xf];
  }
  return out;
}

}
