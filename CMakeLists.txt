cmake_minimum_required(VERSION 3.16)
project(coverage_guided_fuzzer CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "build type" FORCE)
endif()

option(FUZZ_BUILD_TESTS "build the test suite" ON)
set(FUZZ_SANITIZE "" CACHE STRING "sanitizers to enable, for example address,undefined")

if(NOT FUZZ_SANITIZE STREQUAL "")
  if(MSVC)
    add_compile_options(/fsanitize=${FUZZ_SANITIZE})
  else()
    add_compile_options(-fsanitize=${FUZZ_SANITIZE} -fno-omit-frame-pointer)
    add_link_options(-fsanitize=${FUZZ_SANITIZE})
  endif()
endif()

include(CheckCXXSourceCompiles)

set(FUZZ_PROBE_SOURCE "int main() { return 0; }")
set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)

set(CMAKE_REQUIRED_FLAGS "-fsanitize-coverage=trace-pc-guard,trace-cmp -Werror")
check_cxx_source_compiles("${FUZZ_PROBE_SOURCE}" FUZZ_HAVE_TRACE_PC_GUARD)
set(CMAKE_REQUIRED_FLAGS "-fsanitize-coverage=trace-pc,trace-cmp -Werror")
check_cxx_source_compiles("${FUZZ_PROBE_SOURCE}" FUZZ_HAVE_TRACE_PC)
set(CMAKE_REQUIRED_FLAGS "/fsanitize-coverage=inline-8bit-counters")
check_cxx_source_compiles("${FUZZ_PROBE_SOURCE}" FUZZ_HAVE_INLINE_COUNTERS)
set(CMAKE_REQUIRED_FLAGS "/fsanitize-coverage=trace-cmp")
check_cxx_source_compiles("${FUZZ_PROBE_SOURCE}" FUZZ_HAVE_MSVC_TRACE_CMP)
set(CMAKE_REQUIRED_FLAGS "")
set(CMAKE_TRY_COMPILE_TARGET_TYPE EXECUTABLE)

set(FUZZ_COVERAGE_FLAGS "")
set(FUZZ_COVERAGE_BACKEND "manual")
set(FUZZ_HAVE_CMP_TRACING OFF)
if(FUZZ_HAVE_TRACE_PC_GUARD)
  set(FUZZ_COVERAGE_FLAGS -fsanitize-coverage=trace-pc-guard,trace-cmp)
  set(FUZZ_COVERAGE_BACKEND "trace-pc-guard")
  set(FUZZ_HAVE_CMP_TRACING ON)
elseif(FUZZ_HAVE_INLINE_COUNTERS)
  set(FUZZ_COVERAGE_FLAGS /fsanitize-coverage=inline-8bit-counters)
  if(FUZZ_HAVE_MSVC_TRACE_CMP)
    list(APPEND FUZZ_COVERAGE_FLAGS /fsanitize-coverage=trace-cmp)
    set(FUZZ_HAVE_CMP_TRACING ON)
  endif()
  set(FUZZ_COVERAGE_BACKEND "inline-8bit-counters")
elseif(FUZZ_HAVE_TRACE_PC)
  set(FUZZ_COVERAGE_FLAGS -fsanitize-coverage=trace-pc,trace-cmp)
  set(FUZZ_COVERAGE_BACKEND "trace-pc")
  set(FUZZ_HAVE_CMP_TRACING ON)
endif()
message(STATUS "coverage backend: ${FUZZ_COVERAGE_BACKEND}")

add_library(fuzz_engine STATIC
  src/bitmap.cpp
  src/cmplog.cpp
  src/common.cpp
  src/corpus.cpp
  src/coverage.cpp
  src/crash.cpp
  src/dictionary.cpp
  src/executor.cpp
  src/fork_executor.cpp
  src/fs.cpp
  src/fuzzer.cpp
  src/hash.cpp
  src/journal.cpp
  src/minimize.cpp
  src/mutator.cpp
  src/options.cpp
  src/rng.cpp
  src/stats.cpp
  src/subprocess_executor.cpp)

target_include_directories(fuzz_engine PUBLIC
  ${CMAKE_CURRENT_SOURCE_DIR}/include
  ${CMAKE_CURRENT_SOURCE_DIR}/src)

find_package(Threads REQUIRED)
target_link_libraries(fuzz_engine PUBLIC Threads::Threads ${CMAKE_DL_LIBS})

if(MSVC)
  target_compile_definitions(fuzz_engine PUBLIC NOMINMAX WIN32_LEAN_AND_MEAN
                             _CRT_SECURE_NO_WARNINGS)
  target_compile_options(fuzz_engine PRIVATE /W4)
else()
  target_compile_options(fuzz_engine PRIVATE -Wall -Wextra)
endif()

function(add_fuzz_target name)
  cmake_parse_arguments(TARGET_ARG "MANUAL" "" "SOURCES;INCLUDES" ${ARGN})
  add_library(target_${name} OBJECT ${TARGET_ARG_SOURCES})
  target_include_directories(target_${name} PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${TARGET_ARG_INCLUDES})
  if(MSVC)
    target_compile_definitions(target_${name} PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN
                               _CRT_SECURE_NO_WARNINGS)
  endif()
  if(TARGET_ARG_MANUAL OR FUZZ_COVERAGE_BACKEND STREQUAL "manual")
    target_compile_definitions(target_${name} PRIVATE FUZZ_MANUAL_COVERAGE)
  endif()
  if(NOT TARGET_ARG_MANUAL AND NOT FUZZ_COVERAGE_BACKEND STREQUAL "manual")
    target_compile_options(target_${name} PRIVATE ${FUZZ_COVERAGE_FLAGS})
  endif()
  add_executable(fuzz_${name} src/main.cpp $<TARGET_OBJECTS:target_${name}>)
  target_link_libraries(fuzz_${name} PRIVATE fuzz_engine)
endfunction()

add_fuzz_target(json
  SOURCES targets/json/json_parser.cpp targets/json/harness.cpp
  INCLUDES ${CMAKE_CURRENT_SOURCE_DIR}/targets/json)

add_fuzz_target(ini
  SOURCES targets/ini/ini_parser.cpp targets/ini/harness.cpp
  INCLUDES ${CMAKE_CURRENT_SOURCE_DIR}/targets/ini)

add_fuzz_target(tlv
  SOURCES targets/tlv/tlv_parser.cpp targets/tlv/harness.cpp
  INCLUDES ${CMAKE_CURRENT_SOURCE_DIR}/targets/tlv)

add_fuzz_target(puzzle
  SOURCES targets/puzzle/harness.cpp)

set(FUZZ_SQL_ENGINE_DIR "" CACHE PATH "checkout of adwitiyashukla/sql-database-engine")
if(FUZZ_SQL_ENGINE_DIR)
  file(GLOB_RECURSE FUZZ_SQL_SOURCES ${FUZZ_SQL_ENGINE_DIR}/src/*.cpp)
  list(FILTER FUZZ_SQL_SOURCES EXCLUDE REGEX "/(shell|bench)/")
  add_fuzz_target(sqlengine
    SOURCES ${FUZZ_SQL_SOURCES} targets/sqlengine/harness.cpp
    INCLUDES ${FUZZ_SQL_ENGINE_DIR}/src)
  add_fuzz_target(sqlformat
    SOURCES ${FUZZ_SQL_SOURCES} targets/sqlengine/format_harness.cpp
    INCLUDES ${FUZZ_SQL_ENGINE_DIR}/src)
endif()

add_fuzz_target(portable MANUAL
  SOURCES targets/portable/machine.cpp targets/portable/harness.cpp
  INCLUDES ${CMAKE_CURRENT_SOURCE_DIR}/targets/portable)

if(FUZZ_BUILD_TESTS)
  enable_testing()
  add_library(test_stub_target OBJECT tests/stub_target.cpp)
  target_include_directories(test_stub_target PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
  target_compile_definitions(test_stub_target PRIVATE FUZZ_MANUAL_COVERAGE)
  if(MSVC)
    target_compile_definitions(test_stub_target PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN
                               _CRT_SECURE_NO_WARNINGS)
  endif()

  set(FUZZ_TEST_NAMES bitmap rng dictionary mutator cmplog corpus executor journal minimize
      fuzzer options)
  foreach(test_name ${FUZZ_TEST_NAMES})
    add_executable(test_${test_name} tests/test_${test_name}.cpp
                   $<TARGET_OBJECTS:test_stub_target>)
    target_link_libraries(test_${test_name} PRIVATE fuzz_engine)
    target_include_directories(test_${test_name} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
    add_test(NAME ${test_name} COMMAND test_${test_name})
    set_tests_properties(${test_name} PROPERTIES TIMEOUT 300)
  endforeach()

  target_compile_definitions(test_minimize PRIVATE
                             FUZZ_PORTABLE_BINARY="$<TARGET_FILE:fuzz_portable>")

  add_executable(bench_mutate bench/bench_mutate.cpp $<TARGET_OBJECTS:test_stub_target>)
  target_link_libraries(bench_mutate PRIVATE fuzz_engine)

  if(NOT WIN32 AND NOT FUZZ_COVERAGE_BACKEND STREQUAL "manual")
    add_test(NAME ini_overflow_found
             COMMAND fuzz_ini fuzz ${CMAKE_CURRENT_SOURCE_DIR}/seeds/ini
                     -runs=600000 -exit_on_crash=1 -require_crash=1 -quiet=1
                     -out=${CMAKE_CURRENT_BINARY_DIR}/it_ini -seed=11)
    set_tests_properties(ini_overflow_found PROPERTIES TIMEOUT 600)
    add_test(NAME tlv_type_confusion_found
             COMMAND fuzz_tlv fuzz ${CMAKE_CURRENT_SOURCE_DIR}/seeds/tlv
                     -runs=600000 -exit_on_crash=1 -require_crash=1 -quiet=1
                     -out=${CMAKE_CURRENT_BINARY_DIR}/it_tlv -seed=5)
    set_tests_properties(tlv_type_confusion_found PROPERTIES TIMEOUT 600)
    if(FUZZ_HAVE_CMP_TRACING)
      add_test(NAME puzzle_solved_with_cmp
               COMMAND fuzz_puzzle fuzz -runs=600000 -exit_on_crash=1 -require_crash=1 -quiet=1
                       -out=${CMAKE_CURRENT_BINARY_DIR}/it_puzzle -seed=7)
      set_tests_properties(puzzle_solved_with_cmp PROPERTIES TIMEOUT 600)
    endif()
  endif()
endif()
