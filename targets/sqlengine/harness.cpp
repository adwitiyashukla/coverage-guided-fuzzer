#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "fuzz/target.h"
#include "sql/ast.h"
#include "sql/lexer.h"
#include "sql/parser.h"

extern "C" int FuzzTestOneInput(const uint8_t* data, size_t size) {
  const std::string sql(reinterpret_cast<const char*>(data), size);

  std::vector<sqldb::Token> tokens;
  const sqldb::Status tokenized = sqldb::Tokenize(sql, &tokens);
  if (!tokenized.ok()) {
    return 0;
  }

  sqldb::StatementPtr statement;
  const sqldb::Status parsed = sqldb::ParseStatement(sql, &statement);
  if (parsed.ok() && statement != nullptr) {
    FUZZ_COVER(71);
  }

  std::vector<sqldb::StatementPtr> script;
  const sqldb::Status scripted = sqldb::ParseScript(sql, &script);
  if (scripted.ok() && script.size() > 1) {
    FUZZ_COVER(72);
  }
  return 0;
}
