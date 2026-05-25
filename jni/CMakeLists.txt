cmake_minimum_required(VERSION 3.22)
project(tinjector)

set(CMAKE_CXX_STANDARD 17)

add_subdirectory(core)

add_executable(tinjector main.cpp)
target_include_directories(tinjector PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/core)
target_link_libraries(tinjector dl log)
