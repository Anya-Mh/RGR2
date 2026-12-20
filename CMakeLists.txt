cmake_minimum_required(VERSION 3.10)
project(cryptum LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
    add_compile_options(/W4 /WX)
else()
    add_compile_options(-Wall -Wextra -Werror -pedantic)
endif()

add_library(aes SHARED
    src/algos/aes/aes.cpp
    src/algos/aes/aes_core.cpp
)
target_include_directories(aes PRIVATE include)

add_library(chacha20 SHARED
    src/algos/chacha20/chacha20.cpp
    src/algos/chacha20/chacha20_core.cpp
)
target_include_directories(chacha20 PRIVATE include)

add_library(rsa SHARED src/algos/rsa/rsa.cpp)
target_include_directories(rsa PRIVATE include)

if(WIN32)
    target_compile_definitions(aes PRIVATE CRYPTUM_EXPORTS)
    target_compile_definitions(chacha20 PRIVATE CRYPTUM_EXPORTS)
    target_compile_definitions(rsa PRIVATE CRYPTUM_EXPORTS)
endif()

add_executable(cryptum
    src/cryptum/main.cpp
    src/cryptum/loader.cpp
)
add_dependencies(cryptum aes chacha20 rsa)
set_target_properties(aes chacha20 rsa PROPERTIES LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
set_target_properties(cryptum PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
if(UNIX AND NOT APPLE)
    target_link_libraries(cryptum PRIVATE ${CMAKE_DL_LIBS})
endif()

add_executable(cryptum_tests
    src/tests/main.cpp
    src/cryptum/loader.cpp
)
add_dependencies(cryptum_tests aes chacha20 rsa)
set_target_properties(cryptum_tests PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
if(UNIX AND NOT APPLE)
    target_link_libraries(cryptum_tests PRIVATE ${CMAKE_DL_LIBS})
endif()

add_executable(aes_core_test
    src/tests/aes_core_test.cpp
    src/algos/aes/aes_core.cpp
)
add_executable(chacha20_core_test
    src/tests/chacha20_core_test.cpp
    src/algos/chacha20/chacha20_core.cpp
)
add_executable(aes_library_test src/tests/aes_library_test.cpp)
add_executable(chacha20_library_test src/tests/chacha20_library_test.cpp)
add_executable(rsa_library_test src/tests/rsa_library_test.cpp)

target_link_libraries(aes_library_test PRIVATE aes)
target_link_libraries(chacha20_library_test PRIVATE chacha20)
target_link_libraries(rsa_library_test PRIVATE rsa)

enable_testing()
add_test(NAME aes_core COMMAND aes_core_test)
add_test(NAME chacha20_core COMMAND chacha20_core_test)
add_test(NAME aes_library COMMAND aes_library_test)
add_test(NAME chacha20_library COMMAND chacha20_library_test)
add_test(NAME rsa_library COMMAND rsa_library_test)
add_test(NAME all_algorithms COMMAND cryptum_tests)
set_tests_properties(all_algorithms PROPERTIES WORKING_DIRECTORY "$<TARGET_FILE_DIR:aes>")

install(TARGETS cryptum RUNTIME DESTINATION bin)
install(TARGETS aes chacha20 rsa LIBRARY DESTINATION lib RUNTIME DESTINATION bin)
