#include "dictionary.h"

#include <string>

#include "check.h"
#include "fs.h"
#include "rng.h"

using namespace fuzz;

TEST(PlainTokenIsParsed) {
  Bytes token;
  CHECK(ParseDictionaryLine("keyword_if=\"if\"", &token));
  CHECK_EQ(token.size(), 2u);
  CHECK_EQ(token[0], 'i');
  CHECK_EQ(token[1], 'f');
}

TEST(HexEscapeIsDecoded) {
  Bytes token;
  CHECK(ParseDictionaryLine("\"\\x41\\x42\"", &token));
  CHECK_EQ(token.size(), 2u);
  CHECK_EQ(token[0], 'A');
  CHECK_EQ(token[1], 'B');
}

TEST(CharacterEscapesAreDecoded) {
  Bytes token;
  CHECK(ParseDictionaryLine("\"a\\nb\\t\\\\\\\"\"", &token));
  CHECK_EQ(token.size(), 6u);
  CHECK_EQ(token[1], '\n');
  CHECK_EQ(token[3], '\t');
  CHECK_EQ(token[4], '\\');
  CHECK_EQ(token[5], '"');
}

TEST(MalformedLinesAreRejected) {
  Bytes token;
  CHECK(!ParseDictionaryLine("no quotes here", &token));
  CHECK(!ParseDictionaryLine("\"\"", &token));
  CHECK(!ParseDictionaryLine("\"\\q\"", &token));
  CHECK(!ParseDictionaryLine("\"\\x4\"", &token));
}

TEST(DuplicateTokensAreDropped) {
  Dictionary dictionary;
  CHECK(dictionary.Add(Bytes{'a', 'b'}));
  CHECK(!dictionary.Add(Bytes{'a', 'b'}));
  CHECK(dictionary.Add(Bytes{'a', 'c'}));
  CHECK_EQ(dictionary.size(), 2u);
}

TEST(EmptyAndOversizedTokensAreRejected) {
  Dictionary dictionary;
  CHECK(!dictionary.Add(Bytes{}));
  CHECK(!dictionary.Add(Bytes(Dictionary::kMaxTokenSize + 1, 'x')));
  CHECK(dictionary.empty());
}

TEST(FileLoadSkipsCommentsAndBlanks) {
  const std::string path = "test_dict.txt";
  CHECK(WriteFileText(path, "# a comment\n\nfirst=\"alpha\"\nsecond=\"beta\"\n"));
  Dictionary dictionary;
  std::string error;
  CHECK(dictionary.LoadFile(path, &error));
  CHECK_EQ(dictionary.size(), 2u);
  CHECK_EQ(dictionary.user_tokens(), 2u);
}

TEST(MissingFileReportsError) {
  Dictionary dictionary;
  std::string error;
  CHECK(!dictionary.LoadFile("does_not_exist_at_all.txt", &error));
  CHECK(!error.empty());
}

TEST(PickReturnsStoredToken) {
  Dictionary dictionary;
  dictionary.Add(Bytes{'x'});
  dictionary.Add(Bytes{'y'});
  Rng rng(3);
  for (int i = 0; i < 50; ++i) {
    const Bytes& token = dictionary.Pick(&rng);
    CHECK_EQ(token.size(), 1u);
    CHECK(token[0] == 'x' || token[0] == 'y');
  }
}

TEST_MAIN("dictionary")
