#include "chacha20_core.hpp"
#include "../../common/random.hpp"
#include "../../../include/cryptum_api.h"

#include <limits>

using namespace std;

constexpr size_t CHACHA20_COUNTER_LIMIT = static_cast<size_t>(UINT32_MAX) * BLOCK_SIZE;
const AlgorithmInfo CHACHA20_INFO{"chacha20", KEY_SIZE};

static bool transform(ConstBuffer key, ConstBuffer nonce, ConstBuffer input, MutBuffer* output) {
    if (key.data == nullptr || key.size != KEY_SIZE ||
        nonce.data == nullptr || nonce.size != NONCE_SIZE ||
        (input.size > 0 && input.data == nullptr) || output == nullptr ||
        (input.size > 0 && output->data == nullptr) || output->size < input.size ||
        input.size > CHACHA20_COUNTER_LIMIT) {
        return false;
    }
    xor_stream(key.data, nonce.data, 1, input.data, input.size, output->data);
    output->size = input.size;
    return true;
}

extern "C" CRYPTUM_EXPORT const AlgorithmInfo* get_algorithm_info(void) {
    return &CHACHA20_INFO;
}

extern "C" CRYPTUM_EXPORT size_t get_output_size(size_t input_size, int operation_type) {
    if (operation_type == OPERATION_ENCRYPT) {
        if (input_size > numeric_limits<size_t>::max() - NONCE_SIZE) {
            return 0;
        }
        return NONCE_SIZE + input_size;
    }
    if (operation_type == OPERATION_DECRYPT && input_size >= NONCE_SIZE) {
        return input_size - NONCE_SIZE;
    }
    return 0;
}

extern "C" CRYPTUM_EXPORT int encrypt(ConstBuffer key, ConstBuffer input, MutBuffer* output) {
    uint8_t nonce_bytes[NONCE_SIZE]{};
    if (output == nullptr || output->data == nullptr || output->size < get_output_size(input.size, OPERATION_ENCRYPT) ||
        !generate_random_bytes(nonce_bytes, sizeof(nonce_bytes))) {
        return 1;
    }
    ConstBuffer nonce{nonce_bytes, sizeof(nonce_bytes)};
    MutBuffer encrypted{output->data + sizeof(nonce_bytes), output->size - sizeof(nonce_bytes)};
    if (!transform(key, nonce, input, &encrypted)) {
        return 1;
    }
    for (size_t index = 0; index < sizeof(nonce_bytes); ++index) {
        output->data[index] = nonce_bytes[index];
    }
    output->size = sizeof(nonce_bytes) + encrypted.size;
    return 0;
}

extern "C" CRYPTUM_EXPORT int decrypt(ConstBuffer key, ConstBuffer input, MutBuffer* output) {
    if (input.data == nullptr || input.size < NONCE_SIZE || output == nullptr) {
        return 1;
    }
    ConstBuffer nonce{input.data, NONCE_SIZE};
    ConstBuffer cipher{input.data + NONCE_SIZE,
                       input.size - NONCE_SIZE};
    return transform(key, nonce, cipher, output) ? 0 : 1;
}

extern "C" CRYPTUM_EXPORT int generate_key(MutBuffer* output) {
    if (output == nullptr || output->data == nullptr || output->size < KEY_SIZE ||
        !generate_random_bytes(output->data, KEY_SIZE)) {
        return 1;
    }
    output->size = KEY_SIZE;
    return 0;
}

extern "C" CRYPTUM_EXPORT int encrypt_with_iv(ConstBuffer key, ConstBuffer nonce,
                                                ConstBuffer input, MutBuffer* output) {
    if (output == nullptr || output->data == nullptr || output->size < get_output_size(input.size, OPERATION_ENCRYPT)) {
        return 1;
    }
    MutBuffer cipher_output{output->data + NONCE_SIZE,
                            output->size - NONCE_SIZE};
    if (!transform(key, nonce, input, &cipher_output)) {
        return 1;
    }
    for (size_t index = 0; index < NONCE_SIZE; ++index) {
        output->data[index] = nonce.data[index];
    }
    output->size = NONCE_SIZE + cipher_output.size;
    return 0;
}
