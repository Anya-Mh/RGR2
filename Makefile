CXX ?= g++
CXXFLAGS ?= -std=c++17 -Wall -Wextra -Werror -pedantic -O2
BUILD_DIR := build
INCLUDE_DIR := -Iinclude
SHARED_FLAGS := -fPIC -shared
LIBS := $(BUILD_DIR)/libaes.so $(BUILD_DIR)/libchacha20.so $(BUILD_DIR)/librsa.so

.PHONY: all test clean

all: $(BUILD_DIR)/cryptum $(BUILD_DIR)/cryptum_tests $(LIBS) $(BUILD_DIR)/aes_core_test $(BUILD_DIR)/chacha20_core_test $(BUILD_DIR)/aes_library_test $(BUILD_DIR)/chacha20_library_test $(BUILD_DIR)/rsa_library_test

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/libaes.so: src/algos/aes/aes.cpp src/algos/aes/aes_core.cpp src/algos/aes/aes_core.hpp include/cryptum_api.h | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) $(INCLUDE_DIR) $(SHARED_FLAGS) src/algos/aes/aes.cpp src/algos/aes/aes_core.cpp -o $@

$(BUILD_DIR)/libchacha20.so: src/algos/chacha20/chacha20.cpp src/algos/chacha20/chacha20_core.cpp src/algos/chacha20/chacha20_core.hpp include/cryptum_api.h | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) $(INCLUDE_DIR) $(SHARED_FLAGS) src/algos/chacha20/chacha20.cpp src/algos/chacha20/chacha20_core.cpp -o $@

$(BUILD_DIR)/librsa.so: src/algos/rsa/rsa.cpp include/cryptum_api.h | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) $(INCLUDE_DIR) $(SHARED_FLAGS) src/algos/rsa/rsa.cpp -o $@

$(BUILD_DIR)/cryptum: src/cryptum/main.cpp src/cryptum/loader.cpp src/cryptum/loader.hpp include/cryptum_api.h $(LIBS) | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) $(INCLUDE_DIR) src/cryptum/main.cpp src/cryptum/loader.cpp -ldl -o $@

$(BUILD_DIR)/cryptum_tests: src/tests/main.cpp src/cryptum/loader.cpp src/cryptum/loader.hpp include/cryptum_api.h $(LIBS) | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) $(INCLUDE_DIR) src/tests/main.cpp src/cryptum/loader.cpp -ldl -o $@

$(BUILD_DIR)/aes_core_test: src/tests/aes_core_test.cpp src/algos/aes/aes_core.cpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) $^ -o $@

$(BUILD_DIR)/chacha20_core_test: src/tests/chacha20_core_test.cpp src/algos/chacha20/chacha20_core.cpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) $^ -o $@

$(BUILD_DIR)/aes_library_test: src/tests/aes_library_test.cpp $(BUILD_DIR)/libaes.so | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) $(INCLUDE_DIR) $< -L$(BUILD_DIR) -laes -Wl,-rpath,'$$ORIGIN' -o $@

$(BUILD_DIR)/chacha20_library_test: src/tests/chacha20_library_test.cpp $(BUILD_DIR)/libchacha20.so | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) $(INCLUDE_DIR) $< -L$(BUILD_DIR) -lchacha20 -Wl,-rpath,'$$ORIGIN' -o $@

$(BUILD_DIR)/rsa_library_test: src/tests/rsa_library_test.cpp $(BUILD_DIR)/librsa.so | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) $(INCLUDE_DIR) $< -L$(BUILD_DIR) -lrsa -Wl,-rpath,'$$ORIGIN' -o $@

test: all
	cd $(BUILD_DIR) && ./aes_core_test && ./chacha20_core_test && ./aes_library_test && ./chacha20_library_test && ./rsa_library_test && ./cryptum_tests

clean:
	rm -rf $(BUILD_DIR)
