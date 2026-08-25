# coverage-guided-fuzzer

A coverage guided fuzzer for C and C++ targets, written from scratch in C++20.

[![ci](https://github.com/adwitiyashukla/coverage-guided-fuzzer/actions/workflows/ci.yml/badge.svg)](https://github.com/adwitiyashukla/coverage-guided-fuzzer/actions/workflows/ci.yml)

The fuzzer links into the target program. The compiler instruments the target so that every branch
it takes calls back into this runtime. The fuzzer keeps any input that reaches code no earlier input
reached, mutates those inputs to reach more, and saves the ones that crash or hang along with the
bytes that caused it.

It needs a C++20 compiler and CMake. Nothing else.

## What is in here

- A sanitizer coverage runtime that implements the callbacks the compiler emits, with four
  backends so the same engine works under Clang, GCC and MSVC
- Three ways to run a target: in process, one fork per input, and a fork server that reuses a
  child for a batch of inputs
- An input queue with a favored set, an energy score per input, and automatic trimming
- A mutation engine with deterministic stages, havoc, splicing and dictionaries
- Comparison tracing, which turns the constants a target compares against into dictionary tokens
  and rewrites matching bytes in the input
- Crash and hang capture, deduplicated by the coverage the failing run produced
- A single input minimizer and a corpus minimizer
- Parallel workers that share their queues

## Build

```
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

The configure step prints which coverage backend it picked for your compiler.

## Use

Every target builds into its own binary that carries the whole engine. The five bundled targets are
`fuzz_json`, `fuzz_ini`, `fuzz_tlv`, `fuzz_puzzle` and `fuzz_portable`.

```
build/fuzz_json fuzz seeds/json -out=findings -dict=dictionaries/json.dict
build/fuzz_json run findings/crashes/id_000000_sig_6_exit_0.bin
build/fuzz_json tmin findings/crashes/id_000000_sig_6_exit_0.bin smallest.bin
build/fuzz_json cmin findings/queue minimized_corpus
build/fuzz_json cov findings/queue
build/fuzz_json bench seeds/json/basic.json -runs=30000
```

`fuzz` runs the loop, `run` executes one file and reports what happened, `tmin` shrinks a crashing
input, `cmin` reduces a corpus to the smallest set that keeps the same coverage, `cov` reports what
a corpus reaches, and `bench` measures executions per second. `-h` lists every option.

Findings land in the output directory as `queue`, `crashes` and `hangs`.

## Writing a target

A target is one function. Link it with the engine and it becomes a fuzzer.

```cpp
#include "fuzz/target.h"

extern "C" int FuzzTestOneInput(const uint8_t* data, size_t size) {
  MyParser parser;
  parser.Parse(data, size);
  return 0;
}
```

In CMake:

```cmake
add_fuzz_target(myparser
  SOURCES targets/myparser/parser.cpp targets/myparser/harness.cpp
  INCLUDES ${CMAKE_CURRENT_SOURCE_DIR}/targets/myparser)
```

`add_fuzz_target` compiles only the target sources with instrumentation. The engine itself stays
uninstrumented so that its own branches never show up as coverage.

## How it works

### Coverage

The compiler is asked for sanitizer coverage instrumentation. Which flavour is available depends on
the compiler, so the runtime implements four of them and CMake probes for the best one at configure
time:

| Backend | Compiler | Callback the compiler emits |
|---|---|---|
| trace-pc-guard | Clang | `__sanitizer_cov_trace_pc_guard` with a unique id per block |
| inline-8bit-counters | Clang, MSVC | counters incremented inline, read back after each run |
| trace-pc | GCC | `__sanitizer_cov_trace_pc` with only the return address |
| manual | any | `FUZZ_COVER(id)` written into the target by hand |

Each block id is folded into a 64 KB map the way AFL does it, `map[previous ^ current]++`, so the
map records edges between blocks rather than blocks alone. Hit counts are bucketed into powers of
two before comparison, which stops a loop that runs 61 times instead of 60 from looking like new
behaviour.

The trace-pc backend hashes the return address, and a return address moves with address space
layout randomisation. That made coverage from two different processes incomparable, so `cmin` could
drop an input and lose an edge. Addresses are now taken relative to a fixed anchor inside the
module, which makes a map from one process mean the same thing in the next one. That is what makes
the corpus minimization result below exact rather than approximate.

### Running the target

| Executor | Isolation | Where it is used |
|---|---|---|
| in process | none, a crash ends the run | fastest, and the only option on Windows |
| fork per input | full, every input gets a fresh child | the default on Linux and macOS |
| fork server | a child handles a batch of inputs | throughput without giving up recovery |

The fork executor keeps the coverage map, the input buffer and the comparison log in shared memory,
so a child writes its results where the parent can read them. Timeouts are enforced with an interval
timer inside the child and a poll timeout in the parent. A child that crashes is reaped, its exit
status becomes the result for that input, and the next input gets a new child.

Comparison tracing needed the log in shared memory as well. A child in the fork server is created
before the parent decides to switch tracing on, so the flag has to live in memory both processes
can see.

### Choosing what to fuzz next

Every input in the queue records which map slots it touched. For each slot the queue tracks the
cheapest input that covers it, cost being execution time multiplied by length. Walking the slots and
picking those cheapest inputs gives a small favored set that still covers everything seen so far.
The main loop walks the queue in order and skips inputs outside that set most of the time.

Each input then gets an energy score from its speed, how much of the map it covers, and how deep in
the mutation chain it was found. The score decides how many havoc rounds it gets, between 16 and
about 1000.

An input is trimmed the first time it is fuzzed. Blocks are removed while the classified coverage
map stays identical, which usually removes the bytes the target never looked at.

### Mutations

A new input first goes through deterministic stages: single and double bit flips, byte flips,
addition and subtraction at three widths in both byte orders, a table of values that tend to break
code, and dictionary token insertion. These stages are exhaustive, so they only run on inputs up to
512 bytes.

After that comes havoc: between 2 and 128 stacked random mutations chosen from fifteen kinds,
including block deletion, block cloning, dictionary insertion, and splicing bytes in from another
queue entry. Splicing proper joins two inputs at a point where they already differ.

### Comparison tracing

The compiler can also report every integer comparison the target makes. Two things are done with
that stream.

Constants become dictionary tokens. If the target compares something against `0xfeedface`, those
four bytes go into the dictionary in both byte orders, and the mutator starts writing them into
inputs.

The second use is input to state replacement. If the runtime value of a comparison appears somewhere
in the current input, the fuzzer produces a copy with those bytes replaced by the value the target
wanted. This solves a length field or a magic number in one step instead of by search.

The constant is not always the second argument of the callback, which is what the interface
suggests. Both operands have to be treated as candidates or the tokens for half of the comparisons
never get collected.

Comparison instrumentation only sees integer comparisons. A magic string checked with `memcmp` is a
library call, so nothing is reported and the fuzzer is left guessing four or eight exact bytes. When
the target is built with a sanitizer, the sanitizer runtime offers weak hooks for `memcmp`,
`strcmp`, `strncmp` and their case insensitive forms, and this runtime implements them. The bytes
being compared against become tokens the same way.

### Crashes and hangs

A crash is deduplicated by the coverage of the failing run, not by the input, so the same bug found
from a hundred different inputs is written once.

In process execution has a hole on Windows. A stack guard failure there goes through fast fail,
which terminates the process without running vectored handlers, unhandled exception filters or
anything else, so nothing gets the chance to write the crashing input out. Every input is therefore
copied into a memory mapped file before it runs, which costs one memcpy and no system call. If the
fuzzer starts and finds an input still sitting in that file, the previous run died on it, and it is
saved into the crashes directory. On Linux and macOS the signal handler already wrote the same
bytes, so the recovered copy is dropped. Hangs get their own map and their own directory.
While fuzzing, target output is sent to the null device so that a target which prints on every input
does not drown the status line. `run` does not do that, so a sanitizer report is readable when
reproducing a crash.

### Minimizing

`tmin` removes blocks from a crashing input while the crash still happens, then flattens the
remaining bytes towards a single character. It works through a subprocess so that it survives the
crash on any platform, including Windows where there is no fork.

`cmin` runs every input once, then applies the same cheapest-input-per-slot selection the queue uses
to pick a covering subset.

## Results

Measured with GCC 13 on Linux x86-64. Every number below is reproducible with the command shown.

### Finding the planted bugs

Each bundled target has one memory safety bug in it. Starting from the seed corpus in `seeds/`, with
`-seed=3`:

| Target | The bug | Executions to first crash |
|---|---|---|
| tlv | a handler table indexed by an unchecked type byte | 63 |
| ini | a 64 byte stack buffer for a section name | 17,155 |
| puzzle | four staged magic values, then abort | 102,645 |
| json | a 32 byte stack buffer for a number literal | 122,378 |

```
build/fuzz_ini fuzz seeds/ini -seed=3 -exit_on_crash=1 -require_crash=1 -out=findings
```

### What comparison tracing is worth

The puzzle target checks an eight byte value, then a four byte value, then a two byte value, then
two single bytes, and aborts when all of them match. Guessing the first check alone is one chance in
2^64.

| Setting | Result |
|---|---|
| `-cmp=1` | crash after 102,645 executions |
| `-cmp=0` | no crash in 2,000,000 executions, coverage never moved past 4 edges |

The tlv target guards everything behind `memcmp(data, "TLV1", 4)`. Started with no seed corpus at
all, so the four magic bytes have to be invented:

| Build | Result |
|---|---|
| plain build, no interceptors | no crash in 600,000 executions, stuck at 5 edges |
| sanitizer build, memcmp intercepted | crash after 7,696 executions |

### Minimizing

A crashing input for the ini target, and the queue from a 25 second run against the json target:

| Operation | Before | After | Executions |
|---|---|---|---|
| tmin on an ini crash | 870 bytes | 67 bytes | 265 |
| cmin on a json queue | 75 inputs, 355 edges | 29 inputs, 355 edges | 75 |

The 67 byte result is `[` followed by 65 filler bytes and `]`, which is the shortest section name
that overflows a 64 byte buffer.

### Throughput

The json target with a 30 byte input, 30,000 executions per measurement:

| Executor | Executions per second |
|---|---|
| in process | 218,198 |
| fork per input | 2,785 |
| fork server, 200 inputs per child | 21,484 |

Fork cost dominates on this machine. That is the reason the fork server exists.

The mutation engine on its own, from `bench_mutate`:

| Operation | Rate |
|---|---|
| havoc mutation | 524,116 per second |
| input to state rewriting | 251,395 per second |
| classify and scan the 64 KB map | 43,669 per second |

The map operations skip eight bytes at a time when they are all zero, which they almost always are.
Without that the whole loop ran at about 2,000 executions per second because every input paid for
128 KB of scanning.

## Fuzzing my SQL database engine

The point of a fuzzer is what it finds in code that was not written for it. I pointed this one at
[sql-database-engine](https://github.com/adwitiyashukla/sql-database-engine), an embedded SQL engine
I wrote earlier, using the harnesses in `targets/sqlengine`.

```
cmake -S . -B build -DFUZZ_SQL_ENGINE_DIR=/path/to/sql-database-engine
cmake --build build --parallel
build/fuzz_sqlengine fuzz seeds/sqlengine -dict=dictionaries/sql.dict
build/fuzz_sqlformat fuzz seed_databases -max_len=65536 -timeout_ms=2000
```

`seed_databases` is a directory holding one real database file, which the engine's own shell can
create in a few statements. Fuzzing a file format without a valid file to start from wastes most of
the run getting past the header.

`fuzz_sqlengine` feeds the input to the tokenizer and the parser. `fuzz_sqlformat` writes the input
to disk as a database file and opens it, which is the interesting one, because a database file is
the part of an embedded engine that comes from outside.

| Harness | Executions | Edges | Unique crashes | Unique hangs |
|---|---|---|---|---|
| tokenizer and parser | 8,427,269 | 3,126 | 0 | 0 |
| database file | 13,234 | 5,381 | 29 | 13 |

The parser held up. The file format did not. All 29 crash traces reduce to one line,
`src/storage/heap_file.cpp:258`, where the heap file iterator does this:

```cpp
payload_.assign(page.CellData(slot_), page.slot_length(slot_));
```

The slot offset and length come out of the page as it was read from disk, and neither is checked
against the page bounds. A slot whose length field says 42,662 bytes makes the iterator read that
far past a 64 KB buffer. Address sanitizer reports it as a heap buffer overflow inside
`Catalog::Load`, which runs while the database is being opened, so the file does not even need a
query to trigger it.

The hangs are the same function. It walks a page chain with `page_ = page.link()` and stops when the
link is invalid. A link that points back at a page already visited is a cycle, and the loop never
ends. Opening the file is enough.

Both of these need bounds checks on slot metadata and a visited page limit in the iterator. They are
exactly the class of bug that a differential test against SQLite will not find, because SQLite is
never asked to read a corrupted page.

## Layout

```
src/         the engine, one concern per file
include/     the header a target includes
targets/     five bundled targets plus the harnesses for the SQL engine
seeds/       starting inputs
dictionaries/ token files
tests/       93 test cases across 11 binaries
bench/       the mutation engine benchmark
```

## Tests

```
ctest --test-dir build --output-on-failure
```

93 unit test cases cover the coverage map, the random source, the mutators, the comparison log, the
queue scheduling, option parsing, the executors, the crash journal and both minimizers. Some of them exercise the whole
loop. One runs the fuzzer until it reaches a branch guarded by four nested byte checks, starting
from a single byte seed. Others check that a target which crashes and a target which hangs are both
detected and that fuzzing continues afterwards, and that a forked run and an in process run of the
same input produce the same coverage map.

Three more tests fuzz the ini, tlv and puzzle targets for real and fail if the planted bug is not
found inside 600,000 executions. They run wherever the compiler provides instrumentation and the
platform has fork.

CI builds with GCC, Clang, Apple Clang and MSVC, runs the suite under address and undefined behaviour
sanitizers, and checks formatting.

## License

MIT
