#ifndef CHACHA20_CORE_HPP
#define CHACHA20_CORE_HPP

#include <cstddef>
#include <cstdint>

constexpr size_t KEY_SIZE = 32;
constexpr size_t NONCE_SIZE = 12;
constexpr size_t BLOCK_SIZE = 64;

void generate_block(const uint8_t* key, const uint8_t* nonce, uint32_t counter, uint8_t* output);
void xor_stream(const uint8_t* key, const uint8_t* nonce, uint32_t counter,
                const uint8_t* input, size_t size, uint8_t* output);

#endif
