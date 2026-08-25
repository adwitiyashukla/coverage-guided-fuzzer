#ifndef FUZZ_FS_H_
#define FUZZ_FS_H_

#include <string>
#include <vector>

#include "common.h"

namespace fuzz {

bool ReadFileBytes(const std::string& path, Bytes* out);
bool WriteFileBytes(const std::string& path, const Bytes& data);
bool WriteFileText(const std::string& path, const std::string& text);
bool AppendFileText(const std::string& path, const std::string& text);
bool EnsureDirectory(const std::string& path);
bool PathExists(const std::string& path);
bool IsDirectory(const std::string& path);
std::vector<std::string> ListFilesSorted(const std::string& directory);
std::string JoinPath(const std::string& directory, const std::string& name);
std::string BaseName(const std::string& path);
std::string HexDigest(const Bytes& data);

}

#endif
