#include "../../include/cryptum_api.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <vector>

int main() {
    std::array<uint8_t, 16> key{};
    std::array<uint8_t, 16> iv{};
    std::vector<uint8_t> plain(31);
    for (size_t index = 0; index < plain.size(); ++index) {
        plain[index] = static_cast<uint8_t>(index);
    }

    const size_t encrypted_size = get_output_size(plain.size(), OPERATION_ENCRYPT);
    if (encrypted_size != 48) {
        std::fputs("AES output size is incorrect\n", stderr);
        return 1;
    }

    std::vector<uint8_t> encrypted(encrypted_size);
    std::vector<uint8_t> decrypted(get_output_size(encrypted.size(), OPERATION_DECRYPT));
    ConstBuffer key_buffer{key.data(), key.size()};
    ConstBuffer iv_buffer{iv.data(), iv.size()};
    ConstBuffer input_buffer{plain.data(), plain.size()};
    MutBuffer encrypted_buffer{encrypted.data(), encrypted.size()};
    MutBuffer decrypted_buffer{decrypted.data(), decrypted.size()};

    if (encrypt_with_iv(key_buffer, iv_buffer, input_buffer, &encrypted_buffer) != 0) {
        std::fputs("AES encryption failed\n", stderr);
        return 1;
    }
    ConstBuffer encrypted_input{encrypted.data(), encrypted.size()};
    if (decrypt(key_buffer, encrypted_input, &decrypted_buffer) != 0) {
        std::fputs("AES decryption failed\n", stderr);
        return 1;
    }
    if (decrypted_buffer.size != plain.size() ||
        !std::equal(plain.begin(), plain.end(), decrypted.begin())) {
        std::fputs("AES round trip changed data\n", stderr);
        return 1;
    }
    return 0;
}
