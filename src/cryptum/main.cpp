#include "loader.hpp"

#include <algorithm>
#include <array>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

using namespace std;

using Arguments = map<string, string>;
constexpr size_t IO_CHUNK_SIZE = 64 * 1024;
constexpr size_t STREAM_HEADER_SIZE = 8;
constexpr size_t RECORD_LENGTH_SIZE = 4;
constexpr array<uint8_t, STREAM_HEADER_SIZE> STREAM_MAGIC = {
    'C', 'R', 'Y', 'P', 'T', 'U', 'M', '1'
};

const map<string, string> SHORT_OPTIONS = {
    {"-a", "--algorithm"}, {"-m", "--mode"}, {"-k", "--key"},
    {"-i", "--input"}, {"-o", "--output"}, {"-h", "--help"}
};

static void print_help() {
    std::cout << "cryptum - educational multi-algorithm cryptotool\n"
              << "Usage: cryptum --algorithm aes|chacha20|rsa --mode encrypt|decrypt --key FILE [--input FILE] [--output FILE]\n"
              << "       cryptum --algorithm aes|chacha20|rsa --mode generate-key --save-key FILE\n"
              << "Options:\n"
              << "  -h, --help             Show this help\n"
              << "  -a, --algorithm NAME   Select aes, chacha20 or rsa\n"
              << "  -m, --mode MODE        encrypt, decrypt or generate-key\n"
              << "  -k, --key FILE         Read the binary key from a file or '-' (stdin)\n"
              << "  -i, --input FILE       Read binary input from a file or '-' (stdin)\n"
              << "  -o, --output FILE      Write binary output to a file or '-' (stdout)\n"
              << "      --save-key FILE    Save a generated key to a file\n"
              << "      --write-key        Write a generated key to stdout\n"
              << "Input and output default to stdin and stdout. RSA is educational and not suitable for protecting real data.\n";
}

static Arguments parse_arguments(int argc, char** argv) {
    Arguments arguments;
    for (int index = 1; index < argc; ++index) {
        string option = argv[index];
        const auto short_option = SHORT_OPTIONS.find(option);
        if (short_option != SHORT_OPTIONS.end()) {
            option = short_option->second;
        }
        if (option == "--help" || option == "--write-key" || option == "--generate-key") {
            arguments[option] = "true";
            continue;
        }
        if (option.rfind("--", 0) != 0 || index + 1 >= argc) {
            throw std::runtime_error("Invalid or incomplete option: " + option);
        }
        arguments[option] = argv[++index];
    }
    return arguments;
}

static void write_bytes(const string& filename, const uint8_t* data, size_t size) {
    if (filename == "-") {
        std::cout.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(size));
        if (!std::cout) {
            throw std::runtime_error("Cannot write to stdout");
        }
        return;
    }
    std::ofstream file(filename, std::ios::binary);
    if (!file) {
        throw std::runtime_error("Cannot open output file: " + filename);
    }
    file.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(size));
    if (!file) {
        throw std::runtime_error("Error while writing file: " + filename);
    }
}

static void write_record_length(ostream& output, uint32_t length) {
    const array<char, RECORD_LENGTH_SIZE> bytes = {
        static_cast<char>(length), static_cast<char>(length >> 8U),
        static_cast<char>(length >> 16U), static_cast<char>(length >> 24U)
    };
    output.write(bytes.data(), static_cast<streamsize>(bytes.size()));
    if (!output) {
        throw std::runtime_error("Cannot write encrypted data");
    }
}

static uint32_t read_record_length(istream& input) {
    array<uint8_t, RECORD_LENGTH_SIZE> bytes{};
    input.read(reinterpret_cast<char*>(bytes.data()), static_cast<streamsize>(bytes.size()));
    if (input.gcount() == 0 && input.eof()) {
        return 0;
    }
    if (input.gcount() != static_cast<streamsize>(bytes.size())) {
        throw std::runtime_error("Encrypted input has an incomplete record header");
    }
    return static_cast<uint32_t>(bytes[0]) |
        (static_cast<uint32_t>(bytes[1]) << 8U) |
        (static_cast<uint32_t>(bytes[2]) << 16U) |
        (static_cast<uint32_t>(bytes[3]) << 24U);
}

static void write_stream_bytes(ostream& output, const uint8_t* data, size_t size) {
    output.write(reinterpret_cast<const char*>(data), static_cast<streamsize>(size));
    if (!output) {
        throw std::runtime_error("Cannot write output data");
    }
}

static void encrypt_stream(AlgorithmLibrary& library, ConstBuffer key,
                           istream& input, ostream& output) {
    write_stream_bytes(output, STREAM_MAGIC.data(), STREAM_MAGIC.size());
    vector<uint8_t> plain(IO_CHUNK_SIZE);
    vector<uint8_t> cipher(library.get_output_size(IO_CHUNK_SIZE, OPERATION_ENCRYPT));
    while (true) {
        input.read(reinterpret_cast<char*>(plain.data()), static_cast<streamsize>(plain.size()));
        const streamsize bytes_read = input.gcount();
        if (bytes_read < 0) {
            throw std::runtime_error("Error while reading input");
        }
        if (bytes_read == 0) {
            break;
        }
        ConstBuffer plain_buffer{plain.data(), static_cast<size_t>(bytes_read)};
        MutBuffer cipher_buffer{cipher.data(), cipher.size()};
        if (library.encrypt(key, plain_buffer, &cipher_buffer) != 0 || cipher_buffer.size > UINT32_MAX) {
            throw std::runtime_error("Encryption failed");
        }
        write_record_length(output, static_cast<uint32_t>(cipher_buffer.size));
        write_stream_bytes(output, cipher.data(), cipher_buffer.size);
        if (input.bad()) {
            throw std::runtime_error("Error while reading input");
        }
    }
}

static void decrypt_stream(AlgorithmLibrary& library, ConstBuffer key,
                           istream& input, ostream& output) {
    array<uint8_t, STREAM_HEADER_SIZE> header{};
    input.read(reinterpret_cast<char*>(header.data()), static_cast<streamsize>(header.size()));
    if (input.gcount() != static_cast<streamsize>(header.size()) || header != STREAM_MAGIC) {
        throw std::runtime_error("Input is not a cryptum encrypted stream");
    }

    vector<uint8_t> cipher;
    vector<uint8_t> plain;
    const size_t maximum_cipher_size = library.get_output_size(IO_CHUNK_SIZE, OPERATION_ENCRYPT);
    while (true) {
        const uint32_t cipher_size = read_record_length(input);
        if (cipher_size == 0) {
            break;
        }
        if (cipher_size > maximum_cipher_size) {
            throw std::runtime_error("Encrypted record is too large");
        }
        cipher.resize(cipher_size);
        input.read(reinterpret_cast<char*>(cipher.data()), static_cast<streamsize>(cipher.size()));
        if (input.gcount() != static_cast<streamsize>(cipher.size())) {
            throw std::runtime_error("Encrypted input has an incomplete record");
        }
        plain.resize(library.get_output_size(cipher.size(), OPERATION_DECRYPT));
        ConstBuffer cipher_buffer{cipher.data(), cipher.size()};
        MutBuffer plain_buffer{plain.data(), plain.size()};
        if (library.decrypt(key, cipher_buffer, &plain_buffer) != 0) {
            throw std::runtime_error("Decryption failed (invalid key or data)");
        }
        write_stream_bytes(output, plain.data(), plain_buffer.size);
        if (input.bad()) {
            throw std::runtime_error("Error while reading encrypted input");
        }
    }
}

static string argument(const Arguments& arguments, const string& name, const string& default_value = {}) {
    const auto found = arguments.find(name);
    return found == arguments.end() ? default_value : found->second;
}

static void require_argument(const Arguments& arguments, const string& name) {
    if (arguments.find(name) == arguments.end()) {
        throw std::runtime_error("Missing required option: " + name);
    }
}

static int run(const Arguments& arguments) {
    if (arguments.find("--help") != arguments.end() || arguments.empty()) {
        print_help();
        return 0;
    }
    require_argument(arguments, "--algorithm");
    require_argument(arguments, "--mode");

    AlgorithmLibrary library{};
    string error;
    const string algorithm = argument(arguments, "--algorithm");
    if (!load_algorithm(algorithm, &library, &error)) {
        throw std::runtime_error(error);
    }
    try {
        const string mode = argument(arguments, "--mode");
        if (mode == "generate-key") {
            if (arguments.find("--save-key") == arguments.end() && arguments.find("--write-key") == arguments.end()) {
                throw std::runtime_error("Use --save-key FILE or --write-key to save the key");
            }
            vector<uint8_t> key(library.get_info()->key_size);
            MutBuffer key_buffer{key.data(), key.size()};
            if (library.generate_key(&key_buffer) != 0) {
                throw std::runtime_error("Key generation failed");
            }
            if (arguments.find("--save-key") != arguments.end()) {
                write_bytes(argument(arguments, "--save-key"), key.data(), key_buffer.size);
            } else {
                write_bytes("-", key.data(), key_buffer.size);
            }
            unload_algorithm(&library);
            return 0;
        }

        if (mode != "encrypt" && mode != "decrypt") {
            throw std::runtime_error("Unsupported mode: " + mode);
        }
        require_argument(arguments, "--key");
        const string key_file = argument(arguments, "--key");
        const string input_file = argument(arguments, "--input", "-");
        const string output_file = argument(arguments, "--output", "-");
        if ((key_file == "-" && input_file == "-") ||
            (input_file == "-" && output_file == "-") ||
            (input_file != "-" && input_file == output_file)) {
            throw std::runtime_error("Key and input cannot both use stdin");
        }
        ifstream key_file_stream;
        istream* key_input = &cin;
        if (key_file != "-") {
            key_file_stream.open(key_file, std::ios::binary);
            if (!key_file_stream) {
                throw std::runtime_error("Cannot open key file: " + key_file);
            }
            key_input = &key_file_stream;
        }
        vector<uint8_t> key;
        istreambuf_iterator<char> key_iterator(*key_input);
        const istreambuf_iterator<char> end_iterator;
        for (; key_iterator != end_iterator; ++key_iterator) {
            key.push_back(static_cast<uint8_t>(*key_iterator));
        }
        if (key.empty()) {
            throw std::runtime_error("Key file is empty");
        }

        ifstream input_file_stream;
        istream* input = &cin;
        if (input_file != "-") {
            input_file_stream.open(input_file, std::ios::binary);
            if (!input_file_stream) {
                throw std::runtime_error("Cannot open input file: " + input_file);
            }
            input = &input_file_stream;
        }
        ofstream output_file_stream;
        ostream* output = &cout;
        if (output_file != "-") {
            output_file_stream.open(output_file, std::ios::binary);
            if (!output_file_stream) {
                throw std::runtime_error("Cannot open output file: " + output_file);
            }
            output = &output_file_stream;
        }

        ConstBuffer key_buffer{key.data(), key.size()};
        if (mode == "encrypt") {
            encrypt_stream(library, key_buffer, *input, *output);
        } else {
            decrypt_stream(library, key_buffer, *input, *output);
        }
        unload_algorithm(&library);
        return 0;
    } catch (...) {
        unload_algorithm(&library);
        throw;
    }
}

int main(int argc, char** argv) {
    try {
        return run(parse_arguments(argc, argv));
    } catch (const exception& error) {
        cerr << "cryptum: " << error.what() << '\n';
        return 1;
    }
}
