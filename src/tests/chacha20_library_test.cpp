#include "../../include/cryptum_api.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <vector>

int main() {
    std::array<uint8_t, 32> key{};
    std::array<uint8_t, 12> nonce{};
    std::vector<uint8_t> plain(137);
    for (size_t index = 0; index < plain.size(); ++index) {
        plain[index] = static_cast<uint8_t>(index * 3U);
    }

    std::vector<uint8_t> encrypted(get_output_size(plain.size(), OPERATION_ENCRYPT));
    std::vector<uint8_t> decrypted(get_output_size(encrypted.size(), OPERATION_DECRYPT));
    ConstBuffer key_buffer{key.data(), key.size()};
    ConstBuffer nonce_buffer{nonce.data(), nonce.size()};
    ConstBuffer input_buffer{plain.data(), plain.size()};
    MutBuffer encrypted_buffer{encrypted.data(), encrypted.size()};
    MutBuffer decrypted_buffer{decrypted.data(), decrypted.size()};

    if (encrypt_with_iv(key_buffer, nonce_buffer, input_buffer, &encrypted_buffer) != 0) {
        std::fputs("ChaCha20 encryption failed\n", stderr);
        return 1;
    }
    ConstBuffer encrypted_input{encrypted.data(), encrypted_buffer.size};
    if (decrypt(key_buffer, encrypted_input, &decrypted_buffer) != 0) {
        std::fputs("ChaCha20 decryption failed\n", stderr);
        return 1;
    }
    if (decrypted_buffer.size != plain.size() ||
        !std::equal(plain.begin(), plain.end(), decrypted.begin())) {
        std::fputs("ChaCha20 round trip changed data\n", stderr);
        return 1;
    }
    return 0;
}
