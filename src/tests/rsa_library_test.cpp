#include "../../include/cryptum_api.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <vector>

int main() {
    const AlgorithmInfo* info = get_algorithm_info();
    if (info == nullptr || info->key_size == 0) {
        std::fputs("RSA algorithm information is missing\n", stderr);
        return 1;
    }
    std::vector<uint8_t> key(info->key_size);
    MutBuffer key_buffer{key.data(), key.size()};
    if (generate_key(&key_buffer) != 0 || key_buffer.size != info->key_size) {
        std::fputs("RSA key generation failed\n", stderr);
        return 1;
    }

    const std::array<uint8_t, 7> plain = {0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff, 0x42};
    std::vector<uint8_t> encrypted(get_output_size(plain.size(), OPERATION_ENCRYPT));
    std::vector<uint8_t> decrypted(get_output_size(encrypted.size(), OPERATION_DECRYPT));
    ConstBuffer key_input{key.data(), key.size()};
    ConstBuffer plain_input{plain.data(), plain.size()};
    MutBuffer encrypted_output{encrypted.data(), encrypted.size()};
    MutBuffer decrypted_output{decrypted.data(), decrypted.size()};

    if (encrypt(key_input, plain_input, &encrypted_output) != 0) {
        std::fputs("RSA encryption failed\n", stderr);
        return 1;
    }
    ConstBuffer encrypted_input{encrypted.data(), encrypted_output.size};
    if (decrypt(key_input, encrypted_input, &decrypted_output) != 0) {
        std::fputs("RSA decryption failed\n", stderr);
        return 1;
    }
    if (decrypted_output.size != plain.size() ||
        !std::equal(plain.begin(), plain.end(), decrypted.begin())) {
        std::fputs("RSA round trip changed data\n", stderr);
        return 1;
    }
    return 0;
}
