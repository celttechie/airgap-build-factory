cmake_minimum_required(VERSION 3.16)
project(waypoint_filter VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(waypoint_filter src/waypoint_filter.cpp)
target_include_directories(waypoint_filter PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)

enable_testing()
add_executable(test_waypoint_filter tests/test_waypoint_filter.cpp)
target_link_libraries(test_waypoint_filter PRIVATE waypoint_filter)
add_test(NAME waypoint_filter_unit COMMAND test_waypoint_filter)
