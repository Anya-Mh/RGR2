#ifndef RANDOM_HPP
#define RANDOM_HPP

#include <cstddef>
#include <cstdint>
#include <fstream>
#include <stdexcept>

#if defined(_WIN32)
#include <windows.h>
#include <wincrypt.h>
#endif

inline bool generate_random_bytes(uint8_t* destination, size_t size) {
    if (!destination || size == 0) {
        return true;
    }
#if defined(_WIN32)
    HCRYPTPROV provider = 0;
    if (!CryptAcquireContextW(&provider, nullptr, nullptr, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT | CRYPT_SILENT)) {
        return false;
    }
    BOOL status = CryptGenRandom(provider, static_cast<DWORD>(size), destination);
    CryptReleaseContext(provider, 0);
    return (status != FALSE);
#else
    std::ifstream stream("/dev/urandom", std::ios::in | std::ios::binary);
    if (!stream.is_open()) {
        return false;
    }
    stream.read(reinterpret_cast<char*>(destination), static_cast<std::streamsize>(size));
    return stream.good();
#endif
}

#endif // RANDOM_HPP
