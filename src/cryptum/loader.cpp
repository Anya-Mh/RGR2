#include "loader.hpp"

#if defined(_WIN32)
#include <windows.h>
#else
#include <dlfcn.h>
#endif

static void* open_library(const char* name) {
#if defined(_WIN32)
    return reinterpret_cast<void*>(LoadLibraryA(name));
#else
    return dlopen(name, RTLD_NOW | RTLD_LOCAL);
#endif
}

static void close_library(void* handle) {
#if defined(_WIN32)
    FreeLibrary(reinterpret_cast<HMODULE>(handle));
#else
    dlclose(handle);
#endif
}

static void* find_symbol(void* handle, const char* name) {
#if defined(_WIN32)
    return reinterpret_cast<void*>(GetProcAddress(reinterpret_cast<HMODULE>(handle), name));
#else
    return dlsym(handle, name);
#endif
}

bool load_algorithm(const std::string& name, AlgorithmLibrary* library, std::string* error) {
    if (library == nullptr || error == nullptr) {
        return false;
    }
    std::string filename = get_plugin_filename(name);
    void* handle = open_library(filename.c_str());
    if (handle == nullptr) {
        filename = "./" + filename;
        handle = open_library(filename.c_str());
    }
    if (handle == nullptr) {
        *error = "Cannot load algorithm library: " + name;
        return false;
    }

    AlgorithmLibrary loaded{};
    loaded.handle = handle;
    loaded.get_info = reinterpret_cast<decltype(loaded.get_info)>(find_symbol(handle, "get_algorithm_info"));
    loaded.get_output_size = reinterpret_cast<decltype(loaded.get_output_size)>(find_symbol(handle, "get_output_size"));
    loaded.encrypt = reinterpret_cast<decltype(loaded.encrypt)>(find_symbol(handle, "encrypt"));
    loaded.decrypt = reinterpret_cast<decltype(loaded.decrypt)>(find_symbol(handle, "decrypt"));
    loaded.generate_key = reinterpret_cast<decltype(loaded.generate_key)>(find_symbol(handle, "generate_key"));
    if (loaded.get_info == nullptr || loaded.get_output_size == nullptr || loaded.encrypt == nullptr ||
        loaded.decrypt == nullptr || loaded.generate_key == nullptr || loaded.get_info() == nullptr) {
        close_library(handle);
        *error = "Algorithm library has an invalid interface: " + name;
        return false;
    }
    *library = loaded;
    return true;
}

std::string get_plugin_filename(const std::string& name) {
#if defined(_WIN32) || defined(__APPLE__)
    return name + CRYPTUM_PLUGIN_SUFFIX;
#else
    return "lib" + name + CRYPTUM_PLUGIN_SUFFIX;
#endif
}

void unload_algorithm(AlgorithmLibrary* library) {
    if (library != nullptr && library->handle != nullptr) {
        close_library(library->handle);
        *library = {};
    }
}
