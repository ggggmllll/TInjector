cmake_minimum_required(VERSION 3.18.4)

project(tinjector-core)

set(CMAKE_CXX_STANDARD 17)

include_directories(elfio)
include_directories(.)

add_library(tinjector_hide STATIC hide.cpp utils.cpp)
target_link_libraries(tinjector_hide log)
