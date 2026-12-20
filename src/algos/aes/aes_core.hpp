#ifndef AES_CORE_HPP
#define AES_CORE_HPP

#include <cstddef>
#include <cstdint>

constexpr size_t BLOCK_SIZE = 16;
constexpr size_t KEY_SIZE_128 = 16;
constexpr size_t ROUNDS_128 = 10;
constexpr size_t EXPANDED_KEY_SIZE = 176; // 16 * (10 + 1)

void key_expansion(const uint8_t* key, uint8_t* round_keys);

void encrypt_block(const uint8_t* input_block, uint8_t* output_block, const uint8_t* round_keys);

void decrypt_block(const uint8_t* input_block, uint8_t* output_block, const uint8_t* round_keys);

#endif // AES_CORE_HPP
