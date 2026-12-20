#ifndef CRYPTUM_API_H
#define CRYPTUM_API_H

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
    #ifdef CRYPTUM_EXPORTS
        #define CRYPTUM_EXPORT __declspec(dllexport)
    #else
        #define CRYPTUM_EXPORT __declspec(dllimport)
    #endif
#else
    #define CRYPTUM_EXPORT __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

enum OperationType {
    OPERATION_ENCRYPT = 0,
    OPERATION_DECRYPT = 1
};

struct ConstBuffer {
    const uint8_t* data;
    size_t size;
};

struct MutBuffer {
    uint8_t* data;
    size_t size;
};

struct AlgorithmInfo {
    const char* algorithm_name;
    size_t key_size;
};

CRYPTUM_EXPORT const struct AlgorithmInfo* get_algorithm_info(void);

CRYPTUM_EXPORT size_t get_output_size(size_t input_size, int operation_type);

CRYPTUM_EXPORT int encrypt(struct ConstBuffer key, struct ConstBuffer input, struct MutBuffer* output);

CRYPTUM_EXPORT int decrypt(struct ConstBuffer key, struct ConstBuffer input, struct MutBuffer* output);

CRYPTUM_EXPORT int generate_key(struct MutBuffer* output);

/* Функция для детерминированного тестирования алгоритмов с IV (п. 4.4.10.2 ТЗ) */
CRYPTUM_EXPORT int encrypt_with_iv(struct ConstBuffer key, struct ConstBuffer iv, struct ConstBuffer input, struct MutBuffer* output);

#ifdef __cplusplus
}
#endif

#endif /* CRYPTUM_API_H */
