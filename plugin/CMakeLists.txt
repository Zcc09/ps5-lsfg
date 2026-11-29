cmake_minimum_required(VERSION 3.20)

# Built as a subdirectory of etaHEN-Plugins (the CI graft), which provides
# PROJECT_ROOT, PS5_PAYLOAD_SDK and the lib/ stubs.
set(basename "ps5lsfg")
project(${basename} C CXX)

set(PLUGIN_TITLE_ID "PS5LSFG01")
set(PLUGIN_VERSION "0.20")

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS ON)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(D_CWD "${CMAKE_CURRENT_SOURCE_DIR}")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${D_CWD}/../bin)

add_executable(${PROJECT_NAME})
set_target_properties(${PROJECT_NAME} PROPERTIES OUTPUT_NAME "${PROJECT_NAME}.elf")

set(CMAKE_C_FLAGS "--target=x86_64-sie-ps5 -DPPR -DPS5 -fPIC -fPIE -march=znver2 -O2 -g")
set(CMAKE_CXX_FLAGS "${CMAKE_C_FLAGS} -Wno-keyword-macro")

file(GLOB SrcFiles ${D_CWD}/source/*.c ${D_CWD}/source/*.cpp)
target_sources(${PROJECT_NAME} PRIVATE ${SrcFiles})

target_include_directories(${PROJECT_NAME} PRIVATE "${PROJECT_ROOT}/include")

target_link_directories(${PROJECT_NAME} PUBLIC "${PROJECT_ROOT}/lib")
target_link_libraries(${PROJECT_NAME} PUBLIC
	hijacker NidResolver SceLibcInternal SceSystemService SceVideoOut kernel_sys)
