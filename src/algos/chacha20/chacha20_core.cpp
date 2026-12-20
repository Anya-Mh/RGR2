#include "chacha20_core.hpp"

#include <array>

static uint32_t read_little_endian(const uint8_t* bytes) {
    return static_cast<uint32_t>(bytes[0]) |
        (static_cast<uint32_t>(bytes[1]) << 8U) |
        (static_cast<uint32_t>(bytes[2]) << 16U) |
        (static_cast<uint32_t>(bytes[3]) << 24U);
}

static void write_little_endian(uint32_t value, uint8_t* bytes) {
    bytes[0] = static_cast<uint8_t>(value);
    bytes[1] = static_cast<uint8_t>(value >> 8U);
    bytes[2] = static_cast<uint8_t>(value >> 16U);
    bytes[3] = static_cast<uint8_t>(value >> 24U);
}

static uint32_t rotate_left(uint32_t value, unsigned int shift) {
    return (value << shift) | (value >> (32U - shift));
}

static void quarter_round(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d) {
    a += b;
    d ^= a;
    d = rotate_left(d, 16);
    c += d;
    b ^= c;
    b = rotate_left(b, 12);
    a += b;
    d ^= a;
    d = rotate_left(d, 8);
    c += d;
    b ^= c;
    b = rotate_left(b, 7);
}

void generate_block(const uint8_t* key, const uint8_t* nonce, uint32_t counter, uint8_t* output) {
    constexpr std::array<uint32_t, 4> CONSTANTS = {
        0x61707865U, 0x3320646eU, 0x79622d32U, 0x6b206574U
    };
    std::array<uint32_t, 16> state{};
    std::array<uint32_t, 16> working{};

    for (size_t index = 0; index < CONSTANTS.size(); ++index) {
        state[index] = CONSTANTS[index];
    }
    for (size_t index = 0; index < KEY_SIZE / 4; ++index) {
        state[4 + index] = read_little_endian(key + 4 * index);
    }
    state[12] = counter;
    state[13] = read_little_endian(nonce);
    state[14] = read_little_endian(nonce + 4);
    state[15] = read_little_endian(nonce + 8);
    working = state;

    for (size_t round = 0; round < 10; ++round) {
        quarter_round(working[0], working[4], working[8], working[12]);
        quarter_round(working[1], working[5], working[9], working[13]);
        quarter_round(working[2], working[6], working[10], working[14]);
        quarter_round(working[3], working[7], working[11], working[15]);
        quarter_round(working[0], working[5], working[10], working[15]);
        quarter_round(working[1], working[6], working[11], working[12]);
        quarter_round(working[2], working[7], working[8], working[13]);
        quarter_round(working[3], working[4], working[9], working[14]);
    }

    for (size_t index = 0; index < working.size(); ++index) {
        write_little_endian(working[index] + state[index], output + 4 * index);
    }
}

void xor_stream(const uint8_t* key, const uint8_t* nonce, uint32_t counter,
                const uint8_t* input, size_t size, uint8_t* output) {
    std::array<uint8_t, BLOCK_SIZE> block{};
    size_t offset = 0;
    while (offset < size) {
        generate_block(key, nonce, counter, block.data());
        const size_t block_size = (size - offset < BLOCK_SIZE) ? size - offset : BLOCK_SIZE;
        for (size_t index = 0; index < block_size; ++index) {
            output[offset + index] = static_cast<uint8_t>(input[offset + index] ^ block[index]);
        }
        offset += block_size;
        ++counter;
    }
}
