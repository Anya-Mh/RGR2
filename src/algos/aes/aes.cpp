#include "aes_core.hpp"
#include "../../common/random.hpp"
#include "../../../include/cryptum_api.h"

#include <algorithm>
#include <array>
#include <cstring>

using namespace std;

constexpr size_t AES_IV_SIZE = BLOCK_SIZE;
constexpr uint8_t AES_PADDING_LIMIT = static_cast<uint8_t>(BLOCK_SIZE);
const AlgorithmInfo AES_INFO{"aes", KEY_SIZE_128};

static bool buffers_are_valid(ConstBuffer key, ConstBuffer input, MutBuffer* output) {
    return key.data != nullptr && key.size == KEY_SIZE_128 &&
        (input.size == 0 || input.data != nullptr) && output != nullptr &&
        (output->size == 0 || output->data != nullptr);
}

static bool encrypt_data(ConstBuffer key, ConstBuffer iv, ConstBuffer input, MutBuffer* output) {
    if (!buffers_are_valid(key, input, output) || iv.data == nullptr || iv.size != AES_IV_SIZE) {
        return false;
    }
    const size_t padding_size = BLOCK_SIZE - input.size % BLOCK_SIZE;
    const size_t cipher_size = input.size + padding_size;
    if (output->size < AES_IV_SIZE + cipher_size) {
        return false;
    }

    array<uint8_t, EXPANDED_KEY_SIZE> round_keys{};
    array<uint8_t, BLOCK_SIZE> previous{};
    array<uint8_t, BLOCK_SIZE> block{};
    key_expansion(key.data, round_keys.data());
    std::copy(iv.data, iv.data + AES_IV_SIZE, output->data);
    std::copy(iv.data, iv.data + AES_IV_SIZE, previous.begin());

    for (size_t offset = 0; offset < cipher_size; offset += BLOCK_SIZE) {
        for (size_t index = 0; index < BLOCK_SIZE; ++index) {
            const size_t data_index = offset + index;
            uint8_t value = AES_PADDING_LIMIT;
            if (data_index < input.size) {
                value = input.data[data_index];
            } else if (data_index >= input.size + padding_size) {
                value = 0;
            }
            if (data_index >= input.size) {
                value = static_cast<uint8_t>(padding_size);
            }
            block[index] = static_cast<uint8_t>(value ^ previous[index]);
        }
        encrypt_block(block.data(), output->data + AES_IV_SIZE + offset, round_keys.data());
        std::copy(output->data + AES_IV_SIZE + offset,
                  output->data + AES_IV_SIZE + offset + BLOCK_SIZE,
                  previous.begin());
    }

    output->size = AES_IV_SIZE + cipher_size;
    return true;
}

static bool decrypt_data(ConstBuffer key, ConstBuffer input, MutBuffer* output) {
    if (!buffers_are_valid(key, input, output) || input.size < AES_IV_SIZE + BLOCK_SIZE) {
        return false;
    }
    const size_t cipher_size = input.size - AES_IV_SIZE;
    if (cipher_size % BLOCK_SIZE != 0 || output->size < cipher_size) {
        return false;
    }

    array<uint8_t, EXPANDED_KEY_SIZE> round_keys{};
    array<uint8_t, BLOCK_SIZE> previous{};
    array<uint8_t, BLOCK_SIZE> block{};
    key_expansion(key.data, round_keys.data());
    std::copy(input.data, input.data + AES_IV_SIZE, previous.begin());

    for (size_t offset = 0; offset < cipher_size; offset += BLOCK_SIZE) {
        const uint8_t* cipher_block = input.data + AES_IV_SIZE + offset;
        decrypt_block(cipher_block, block.data(), round_keys.data());
        for (size_t index = 0; index < BLOCK_SIZE; ++index) {
            output->data[offset + index] = static_cast<uint8_t>(block[index] ^ previous[index]);
        }
        copy(cipher_block, cipher_block + BLOCK_SIZE, previous.begin());
    }

    const uint8_t padding_size = output->data[cipher_size - 1];
    if (padding_size == 0 || padding_size > AES_PADDING_LIMIT) {
        return false;
    }
    for (size_t index = 0; index < padding_size; ++index) {
        if (output->data[cipher_size - 1 - index] != padding_size) {
            return false;
        }
    }

    output->size = cipher_size - padding_size;
    return true;
}

extern "C" CRYPTUM_EXPORT const AlgorithmInfo* get_algorithm_info(void) {
    return &AES_INFO;
}

extern "C" CRYPTUM_EXPORT size_t get_output_size(size_t input_size, int operation_type) {
    if (operation_type == OPERATION_ENCRYPT) {
        const size_t padding_size = BLOCK_SIZE - input_size % BLOCK_SIZE;
        return AES_IV_SIZE + input_size + padding_size;
    }
    if (operation_type == OPERATION_DECRYPT && input_size >= AES_IV_SIZE) {
        return input_size - AES_IV_SIZE;
    }
    return 0;
}

extern "C" CRYPTUM_EXPORT int encrypt(ConstBuffer key, ConstBuffer input, MutBuffer* output) {
    array<uint8_t, AES_IV_SIZE> iv{};
    if (!generate_random_bytes(iv.data(), iv.size())) {
        return 1;
    }
    ConstBuffer iv_buffer{iv.data(), iv.size()};
    const bool result = encrypt_data(key, iv_buffer, input, output);
    return result ? 0 : 1;
}

extern "C" CRYPTUM_EXPORT int decrypt(ConstBuffer key, ConstBuffer input, MutBuffer* output) {
    return decrypt_data(key, input, output) ? 0 : 1;
}

extern "C" CRYPTUM_EXPORT int generate_key(MutBuffer* output) {
    if (output == nullptr || output->data == nullptr || output->size < KEY_SIZE_128 ||
        !generate_random_bytes(output->data, KEY_SIZE_128)) {
        return 1;
    }
    output->size = KEY_SIZE_128;
    return 0;
}

extern "C" CRYPTUM_EXPORT int encrypt_with_iv(ConstBuffer key, ConstBuffer iv, ConstBuffer input, MutBuffer* output) {
    return encrypt_data(key, iv, input, output) ? 0 : 1;
}
