#include "../algos/aes/aes_core.hpp"

#include <array>
#include <cstdint>
#include <cstdio>

int main() {
    const std::array<uint8_t, 16> key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };
    const std::array<uint8_t, 16> plain = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff
    };
    const std::array<uint8_t, 16> expected = {
        0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
        0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a
    };

    std::array<uint8_t, EXPANDED_KEY_SIZE> round_keys{};
    std::array<uint8_t, 16> encrypted{};
    std::array<uint8_t, 16> decrypted{};
    key_expansion(key.data(), round_keys.data());
    encrypt_block(plain.data(), encrypted.data(), round_keys.data());
    decrypt_block(encrypted.data(), decrypted.data(), round_keys.data());

    if (encrypted != expected || decrypted != plain) {
        std::fputs("AES-128 known-answer test failed\n", stderr);
        return 1;
    }
    return 0;
}
