#include "../cryptum/loader.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

static bool test_round_trip(const std::string& algorithm, const std::vector<uint8_t>& input) {
    AlgorithmLibrary library{};
    std::string error;
    if (!load_algorithm(algorithm, &library, &error)) {
        std::cerr << error << '\n';
        return false;
    }

    std::vector<uint8_t> key(library.get_info()->key_size);
    MutBuffer key_buffer{key.data(), key.size()};
    if (library.generate_key(&key_buffer) != 0) {
        std::cerr << algorithm << ": key generation failed\n";
        unload_algorithm(&library);
        return false;
    }

    const size_t encrypted_size = library.get_output_size(input.size(), OPERATION_ENCRYPT);
    std::vector<uint8_t> encrypted(encrypted_size);
    std::vector<uint8_t> decrypted(library.get_output_size(encrypted_size, OPERATION_DECRYPT));
    ConstBuffer key_input{key.data(), key_buffer.size};
    ConstBuffer plain_input{input.data(), input.size()};
    MutBuffer encrypted_output{encrypted.data(), encrypted.size()};
    MutBuffer decrypted_output{decrypted.data(), decrypted.size()};

    const bool encrypted_ok = library.encrypt(key_input, plain_input, &encrypted_output) == 0;
    ConstBuffer cipher_input{encrypted.data(), encrypted_output.size};
    const bool decrypted_ok = encrypted_ok && library.decrypt(key_input, cipher_input, &decrypted_output) == 0;
    const bool equal = decrypted_ok && decrypted_output.size == input.size() &&
        std::equal(input.begin(), input.end(), decrypted.begin());
    if (!equal) {
        std::cerr << algorithm << ": round-trip test failed\n";
    }

    unload_algorithm(&library);
    return equal;
}

int main() {
    const std::array<std::vector<uint8_t>, 3> inputs = {
        std::vector<uint8_t>{},
        std::vector<uint8_t>{0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff},
        std::vector<uint8_t>(1025, 0x5a)
    };
    const std::array<std::string, 3> algorithms = {"aes", "chacha20", "rsa"};
    for (const std::string& algorithm : algorithms) {
        for (const std::vector<uint8_t>& input : inputs) {
            if (!test_round_trip(algorithm, input)) {
                return 1;
            }
        }
    }
    std::cout << "All crypto tests passed\n";
    return 0;
}
