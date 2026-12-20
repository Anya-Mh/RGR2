#include "../../common/random.hpp"
#include "../../../include/cryptum_api.h"

#include <array>
#include <cstdint>
#include <cstring>
#include <limits>

constexpr size_t RSA_KEY_SIZE = 24;
constexpr size_t RSA_INPUT_BLOCK_SIZE = 2;
constexpr size_t RSA_OUTPUT_BLOCK_SIZE = 8;
constexpr size_t RSA_KEY_MAGIC_SIZE = 4;
constexpr std::array<uint8_t, RSA_KEY_MAGIC_SIZE> RSA_KEY_MAGIC = {'R', 'S', 'A', '1'};
constexpr std::array<uint32_t, 5> MILLER_RABIN_BASES = {2, 3, 5, 7, 11};
static const AlgorithmInfo RSA_INFO{"rsa", RSA_KEY_SIZE};

struct RsaKey {
    uint64_t modulus;
    uint32_t public_exponent;
    uint64_t private_exponent;
};

static uint64_t greatest_common_divisor(uint64_t left, uint64_t right) {
    while (right != 0) {
        const uint64_t remainder = left % right;
        left = right;
        right = remainder;
    }
    return left;
}

static uint64_t multiply_modulo(uint64_t left, uint64_t right, uint64_t modulus) {
    return static_cast<uint64_t>((static_cast<__uint128_t>(left) * right) % modulus);
}

static uint64_t power_modulo(uint64_t base, uint64_t exponent, uint64_t modulus) {
    uint64_t result = 1;
    base %= modulus;
    while (exponent != 0) {
        if ((exponent & 1U) != 0) {
            result = multiply_modulo(result, base, modulus);
        }
        base = multiply_modulo(base, base, modulus);
        exponent >>= 1U;
    }
    return result;
}

static bool is_probable_prime(uint32_t candidate) {
    if (candidate < 2) {
        return false;
    }
    for (uint32_t divisor : {2U, 3U, 5U, 7U, 11U, 13U, 17U, 19U, 23U, 29U, 31U, 37U}) {
        if (candidate == divisor) {
            return true;
        }
        if (candidate % divisor == 0) {
            return false;
        }
    }

    uint32_t odd_part = candidate - 1;
    unsigned int powers_of_two = 0;
    while ((odd_part & 1U) == 0) {
        odd_part >>= 1U;
        ++powers_of_two;
    }
    for (uint32_t base : MILLER_RABIN_BASES) {
        if (base >= candidate) {
            continue;
        }
        uint64_t value = power_modulo(base, odd_part, candidate);
        if (value == 1 || value == candidate - 1) {
            continue;
        }
        bool probably_composite = true;
        for (unsigned int power = 1; power < powers_of_two; ++power) {
            value = multiply_modulo(value, value, candidate);
            if (value == candidate - 1) {
                probably_composite = false;
                break;
            }
        }
        if (probably_composite) {
            return false;
        }
    }
    return true;
}

static bool generate_prime(uint32_t* prime) {
    if (prime == nullptr) {
        return false;
    }
    for (size_t attempt = 0; attempt < 100000; ++attempt) {
        uint32_t candidate = 0;
        if (!generate_random_bytes(reinterpret_cast<uint8_t*>(&candidate), sizeof(candidate))) {
            return false;
        }
        candidate |= 0x80000001U;
        candidate &= 0x7fffffffU;
        candidate |= 0x40000001U;
        if (is_probable_prime(candidate)) {
            *prime = candidate;
            return true;
        }
    }
    return false;
}

static bool modular_inverse(uint64_t value, uint64_t modulus, uint64_t* inverse) {
    int64_t old_remainder = static_cast<int64_t>(value);
    int64_t remainder = static_cast<int64_t>(modulus);
    int64_t old_coefficient = 1;
    int64_t coefficient = 0;
    while (remainder != 0) {
        const int64_t quotient = old_remainder / remainder;
        const int64_t next_remainder = old_remainder - quotient * remainder;
        const int64_t next_coefficient = old_coefficient - quotient * coefficient;
        old_remainder = remainder;
        remainder = next_remainder;
        old_coefficient = coefficient;
        coefficient = next_coefficient;
    }
    if (old_remainder != 1) {
        return false;
    }
    old_coefficient %= static_cast<int64_t>(modulus);
    if (old_coefficient < 0) {
        old_coefficient += static_cast<int64_t>(modulus);
    }
    *inverse = static_cast<uint64_t>(old_coefficient);
    return true;
}

static void write_uint32(uint32_t value, uint8_t* output) {
    for (size_t index = 0; index < 4; ++index) {
        output[index] = static_cast<uint8_t>(value >> (8U * index));
    }
}

static uint32_t read_uint32(const uint8_t* input) {
    uint32_t value = 0;
    for (size_t index = 0; index < 4; ++index) {
        value |= static_cast<uint32_t>(input[index]) << (8U * index);
    }
    return value;
}

static void write_uint64(uint64_t value, uint8_t* output) {
    for (size_t index = 0; index < 8; ++index) {
        output[index] = static_cast<uint8_t>(value >> (8U * index));
    }
}

static uint64_t read_uint64(const uint8_t* input) {
    uint64_t value = 0;
    for (size_t index = 0; index < 8; ++index) {
        value |= static_cast<uint64_t>(input[index]) << (8U * index);
    }
    return value;
}

static bool read_key(ConstBuffer input, RsaKey* key) {
    if (input.data == nullptr || input.size != RSA_KEY_SIZE || key == nullptr ||
        std::memcmp(input.data, RSA_KEY_MAGIC.data(), RSA_KEY_MAGIC_SIZE) != 0) {
        return false;
    }
    key->modulus = read_uint64(input.data + 4);
    key->public_exponent = read_uint32(input.data + 12);
    key->private_exponent = read_uint64(input.data + 16);
    return key->modulus > 0 && key->public_exponent > 1 && key->private_exponent > 1;
}

static bool encrypt_data(ConstBuffer key_input, ConstBuffer input, MutBuffer* output) {
    RsaKey key{};
    if (!read_key(key_input, &key) || (input.size > 0 && input.data == nullptr) ||
        output == nullptr || (input.size > 0 && output->data == nullptr) ||
        output->size < get_output_size(input.size, OPERATION_ENCRYPT)) {
        return false;
    }
    if (input.size == 0) {
        output->size = 0;
        return true;
    }

    size_t input_offset = 0;
    size_t output_offset = 0;
    while (input_offset < input.size) {
        const size_t block_size = (input.size - input_offset < RSA_INPUT_BLOCK_SIZE)
            ? input.size - input_offset : RSA_INPUT_BLOCK_SIZE;
        uint8_t random_byte = 0;
        if (!generate_random_bytes(&random_byte, sizeof(random_byte))) {
            return false;
        }
        const uint32_t plain_block = (static_cast<uint32_t>(random_byte) << 24U) |
            (static_cast<uint32_t>(block_size) << 16U) |
            (static_cast<uint32_t>(input.data[input_offset]) << 8U) |
            ((block_size == 2) ? input.data[input_offset + 1] : 0U);
        const uint64_t cipher_block = power_modulo(plain_block, key.public_exponent, key.modulus);
        write_uint64(cipher_block, output->data + output_offset);
        input_offset += block_size;
        output_offset += RSA_OUTPUT_BLOCK_SIZE;
    }
    output->size = output_offset;
    return true;
}

static bool decrypt_data(ConstBuffer key_input, ConstBuffer input, MutBuffer* output) {
    RsaKey key{};
    if (!read_key(key_input, &key) || (input.size > 0 && input.data == nullptr) ||
        input.size % RSA_OUTPUT_BLOCK_SIZE != 0 || output == nullptr ||
        (input.size > 0 && output->data == nullptr) ||
        output->size < get_output_size(input.size, OPERATION_DECRYPT)) {
        return false;
    }
    if (input.size == 0) {
        output->size = 0;
        return true;
    }

    size_t output_offset = 0;
    for (size_t input_offset = 0; input_offset < input.size; input_offset += RSA_OUTPUT_BLOCK_SIZE) {
        const uint64_t cipher_block = read_uint64(input.data + input_offset);
        if (cipher_block >= key.modulus) {
            return false;
        }
        const uint64_t decoded = power_modulo(cipher_block, key.private_exponent, key.modulus);
        if (decoded > UINT32_MAX) {
            return false;
        }
        const uint32_t plain_block = static_cast<uint32_t>(decoded);
        const size_t block_size = (plain_block >> 16U) & 0xffU;
        if (block_size == 0 || block_size > RSA_INPUT_BLOCK_SIZE ||
            (block_size == 1 && (plain_block & 0xffU) != 0)) {
            return false;
        }
        if (output_offset + block_size > output->size) {
            return false;
        }
        output->data[output_offset] = static_cast<uint8_t>(plain_block >> 8U);
        if (block_size == 2) {
            output->data[output_offset + 1] = static_cast<uint8_t>(plain_block);
        }
        output_offset += block_size;
    }
    output->size = output_offset;
    return true;
}

extern "C" CRYPTUM_EXPORT const AlgorithmInfo* get_algorithm_info(void) {
    return &RSA_INFO;
}

extern "C" CRYPTUM_EXPORT size_t get_output_size(size_t input_size, int operation_type) {
    if (operation_type == OPERATION_ENCRYPT) {
        const size_t blocks = input_size / RSA_INPUT_BLOCK_SIZE + (input_size % RSA_INPUT_BLOCK_SIZE != 0 ? 1U : 0U);
        if (blocks > std::numeric_limits<size_t>::max() / RSA_OUTPUT_BLOCK_SIZE) {
            return 0;
        }
        return blocks * RSA_OUTPUT_BLOCK_SIZE;
    }
    if (operation_type == OPERATION_DECRYPT && input_size % RSA_OUTPUT_BLOCK_SIZE == 0) {
        return (input_size / RSA_OUTPUT_BLOCK_SIZE) * RSA_INPUT_BLOCK_SIZE;
    }
    return 0;
}

extern "C" CRYPTUM_EXPORT int generate_key(MutBuffer* output) {
    if (output == nullptr || output->data == nullptr || output->size < RSA_KEY_SIZE) {
        return 1;
    }
    uint32_t first_prime = 0;
    uint32_t second_prime = 0;
    if (!generate_prime(&first_prime)) {
        return 1;
    }
    do {
        if (!generate_prime(&second_prime)) {
            return 1;
        }
    } while (first_prime == second_prime);

    const uint64_t modulus = static_cast<uint64_t>(first_prime) * second_prime;
    const uint64_t totient = static_cast<uint64_t>(first_prime - 1U) * (second_prime - 1U);
    constexpr uint32_t public_exponent = 65537;
    uint64_t private_exponent = 0;
    if (greatest_common_divisor(public_exponent, totient) != 1 ||
        !modular_inverse(public_exponent, totient, &private_exponent)) {
        return 1;
    }

    std::copy(RSA_KEY_MAGIC.begin(), RSA_KEY_MAGIC.end(), output->data);
    write_uint64(modulus, output->data + 4);
    write_uint32(public_exponent, output->data + 12);
    write_uint64(private_exponent, output->data + 16);
    output->size = RSA_KEY_SIZE;
    return 0;
}

extern "C" CRYPTUM_EXPORT int encrypt(ConstBuffer key, ConstBuffer input, MutBuffer* output) {
    return encrypt_data(key, input, output) ? 0 : 1;
}

extern "C" CRYPTUM_EXPORT int decrypt(ConstBuffer key, ConstBuffer input, MutBuffer* output) {
    return decrypt_data(key, input, output) ? 0 : 1;
}
