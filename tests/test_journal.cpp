#include "journal.h"

#include <string>

#include "check.h"
#include "fs.h"

using namespace fuzz;

namespace {

Bytes Make(const std::string& text) {
  return Bytes(text.begin(), text.end());
}

}

TEST(FreshJournalHasNothingToRecover) {
  EnsureDirectory("test_journal_tmp");
  const std::string path = "test_journal_tmp/fresh.bin";
  InputJournal journal;
  CHECK(journal.Open(path, 256));
  CHECK(journal.active());
  Bytes recovered;
  CHECK(!InputJournal::Recover(path, 256, &recovered));
  journal.Close();
}

TEST(RecordedInputIsRecoverable) {
  EnsureDirectory("test_journal_tmp");
  const std::string path = "test_journal_tmp/recorded.bin";
  InputJournal journal;
  CHECK(journal.Open(path, 256));
  const Bytes input = Make("the input that killed the process");
  journal.Record(input.data(), input.size());
  Bytes recovered;
  CHECK(InputJournal::Recover(path, 256, &recovered));
  CHECK(recovered == input);
  journal.Close();
}

TEST(LastRecordWins) {
  EnsureDirectory("test_journal_tmp");
  const std::string path = "test_journal_tmp/last.bin";
  InputJournal journal;
  CHECK(journal.Open(path, 256));
  for (int i = 0; i < 50; ++i) {
    const Bytes input = Make("input number " + std::to_string(i));
    journal.Record(input.data(), input.size());
  }
  Bytes recovered;
  CHECK(InputJournal::Recover(path, 256, &recovered));
  CHECK(recovered == Make("input number 49"));
  journal.Close();
}

TEST(ClearedJournalRecoversNothing) {
  EnsureDirectory("test_journal_tmp");
  const std::string path = "test_journal_tmp/cleared.bin";
  InputJournal journal;
  CHECK(journal.Open(path, 256));
  const Bytes input = Make("something");
  journal.Record(input.data(), input.size());
  journal.Clear();
  Bytes recovered;
  CHECK(!InputJournal::Recover(path, 256, &recovered));
  journal.Close();
}

TEST(OversizedInputIsTruncatedToCapacity) {
  EnsureDirectory("test_journal_tmp");
  const std::string path = "test_journal_tmp/big.bin";
  InputJournal journal;
  CHECK(journal.Open(path, 16));
  const Bytes input(64, 'x');
  journal.Record(input.data(), input.size());
  Bytes recovered;
  CHECK(InputJournal::Recover(path, 16, &recovered));
  CHECK_EQ(recovered.size(), 16u);
  journal.Close();
}

TEST(MissingFileRecoversNothing) {
  Bytes recovered;
  CHECK(!InputJournal::Recover("test_journal_tmp/does_not_exist.bin", 256, &recovered));
}

TEST_MAIN("journal")
