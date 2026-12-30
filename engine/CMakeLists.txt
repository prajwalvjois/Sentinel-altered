cmake_minimum_required(VERSION 3.16)
project(sentinel_engine C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

add_library(sentinel_core STATIC
  src/analysis.c
  src/avl_tree.c
  src/dataset.c
  src/engine.c
  src/graph.c
  src/hash_table.c
  src/investigate.c
  src/json.c
  src/lab.c
  src/linear.c
  src/min_heap.c
  src/model.c
  src/report.c
  src/server.c
  src/simulator.c
  src/trie.c
  src/util.c)
target_include_directories(sentinel_core PUBLIC include)
target_compile_options(sentinel_core PRIVATE -Wall -Wextra)
if(WIN32)
  target_link_libraries(sentinel_core PUBLIC ws2_32)
else()
  target_link_libraries(sentinel_core PUBLIC m)
endif()

add_executable(sentinel_engine src/main.c)
target_link_libraries(sentinel_engine PRIVATE sentinel_core)

add_executable(sentinel_tests tests/test_main.c tests/test_server.c)
target_link_libraries(sentinel_tests PRIVATE sentinel_core)

enable_testing()
add_test(NAME sentinel_tests COMMAND sentinel_tests)
