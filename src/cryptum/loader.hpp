#ifndef LOADER_HPP
#define LOADER_HPP

#include "../../include/cryptum_api.h"

#include <string>

#if defined(_WIN32)
#define CRYPTUM_PLUGIN_SUFFIX ".dll"
#elif defined(__APPLE__)
#define CRYPTUM_PLUGIN_SUFFIX ".dylib"
#else
#define CRYPTUM_PLUGIN_SUFFIX ".so"
#endif

struct AlgorithmLibrary {
    void* handle;
    const AlgorithmInfo* (*get_info)();
    size_t (*get_output_size)(size_t, int);
    int (*encrypt)(ConstBuffer, ConstBuffer, MutBuffer*);
    int (*decrypt)(ConstBuffer, ConstBuffer, MutBuffer*);
    int (*generate_key)(MutBuffer*);
};

bool load_algorithm(const std::string& name, AlgorithmLibrary* library, std::string* error);
std::string get_plugin_filename(const std::string& name);
void unload_algorithm(AlgorithmLibrary* library);

#endif
