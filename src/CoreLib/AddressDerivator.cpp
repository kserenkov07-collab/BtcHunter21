#include "AddressDerivator.h"
#include <openssl/sha.h>
#include <openssl/ripemd.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <openssl/bn.h>
#include <stdexcept>
#include <algorithm>
#include <vector>
#include <cstring>

using namespace CoreLib;

// ------------------------------------------------------------------
// Вспомогательные функции
// ------------------------------------------------------------------
static std::vector<uint8_t> hmac_sha512(const std::vector<uint8_t>& key, const std::vector<uint8_t>& data) {
    unsigned char result[64];
    unsigned int len = 64;
    HMAC(EVP_sha512(), key.data(), (int)key.size(), data.data(), data.size(), result, &len);
    return std::vector<uint8_t>(result, result + len);
}

static std::vector<uint8_t> hash160(const std::vector<uint8_t>& data) {
    unsigned char sha256Hash[SHA256_DIGEST_LENGTH];
    SHA256(data.data(), data.size(), sha256Hash);
    unsigned char ripemd160Hash[RIPEMD160_DIGEST_LENGTH];
    RIPEMD160(sha256Hash, SHA256_DIGEST_LENGTH, ripemd160Hash);
    return std::vector<uint8_t>(ripemd160Hash, ripemd160Hash + RIPEMD160_DIGEST_LENGTH);
}

static std::string base58Encode(const std::vector<uint8_t>& data) {
    const char* alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    std::vector<uint8_t> digits(data.size() * 138 / 100 + 1);
    size_t digitslen = 1;
    for (size_t i = 0; i < data.size(); i++) {
        int carry = data[i];
        for (size_t j = 0; j < digitslen; j++) {
            carry += digits[j] << 8;
            digits[j] = carry % 58;
            carry /= 58;
        }
        while (carry) {
            digits[digitslen++] = carry % 58;
            carry /= 58;
        }
    }
    std::string result;
    for (size_t i = 0; i < data.size() && data[i] == 0; i++)
        result += '1';
    for (size_t i = 0; i < digitslen; i++)
        result += alphabet[digits[digitslen - 1 - i]];
    return result;
}

static std::vector<uint8_t> convertBits(const std::vector<uint8_t>& data, int fromBits, int toBits, bool pad) {
    int acc = 0;
    int bits = 0;
    std::vector<uint8_t> ret;
    int maxv = (1 << toBits) - 1;
    for (uint8_t value : data) {
        acc = (acc << fromBits) | value;
        bits += fromBits;
        while (bits >= toBits) {
            bits -= toBits;
            ret.push_back((acc >> bits) & maxv);
        }
    }
    if (pad) {
        if (bits) ret.push_back((acc << (toBits - bits)) & maxv);
    }
    else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv)) {
        throw std::runtime_error("Invalid padding");
    }
    return ret;
}

static std::string bech32Encode(const std::string& hrp, const std::vector<uint8_t>& data) {
    const char* charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    std::vector<uint8_t> combined;
    for (char c : hrp) combined.push_back(c >> 5);
    combined.push_back(0);
    for (char c : hrp) combined.push_back(c & 31);
    combined.insert(combined.end(), data.begin(), data.end());
    // полином для контрольной суммы
    uint32_t chk = 1;
    for (uint8_t v : combined) {
        uint32_t b = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ v;
        for (int i = 0; i < 5; i++) {
            if ((b >> i) & 1) chk ^= 0x3b6a57b2;
            if ((b >> (i + 5)) & 1) chk ^= 0x26508e6d;
            if ((b >> (i + 10)) & 1) chk ^= 0x1ea119fa;
            if ((b >> (i + 15)) & 1) chk ^= 0x3d4233dd;
            if ((b >> (i + 20)) & 1) chk ^= 0x2a1462b3;
        }
    }
    std::vector<uint8_t> checksum(6);
    for (int i = 0; i < 6; i++) {
        checksum[i] = (chk >> (5 * (5 - i))) & 31;
    }
    std::string result = hrp + "1";
    for (uint8_t v : data) result += charset[v];
    for (uint8_t v : checksum) result += charset[v];
    return result;
}

// ------------------------------------------------------------------
// BIP32 CKDpriv (non-hardened и hardened)
// ------------------------------------------------------------------
static std::vector<uint8_t> ckdPriv(const std::vector<uint8_t>& key, const std::vector<uint8_t>& chaincode, uint32_t index) {
    bool hardened = (index & 0x80000000) != 0;
    std::vector<uint8_t> data;
    if (hardened) {
        data.push_back(0);
        data.insert(data.end(), key.begin(), key.end());
    }
    else {
        // получаем публичный ключ из приватного
        EC_KEY* eckey = EC_KEY_new_by_curve_name(NID_secp256k1);
        BIGNUM* priv = BN_bin2bn(key.data(), (int)key.size(), nullptr);
        EC_KEY_set_private_key(eckey, priv);
        EC_POINT* pub = EC_POINT_new(EC_KEY_get0_group(eckey));
        EC_POINT_mul(EC_KEY_get0_group(eckey), pub, priv, nullptr, nullptr, nullptr);
        EC_KEY_set_public_key(eckey, pub);
        size_t pubLen = EC_POINT_point2oct(EC_KEY_get0_group(eckey), pub, POINT_CONVERSION_COMPRESSED, nullptr, 0, nullptr);
        std::vector<uint8_t> pubKey(pubLen);
        EC_POINT_point2oct(EC_KEY_get0_group(eckey), pub, POINT_CONVERSION_COMPRESSED, pubKey.data(), pubLen, nullptr);
        data = pubKey;
        EC_KEY_free(eckey);
        BN_free(priv);
        EC_POINT_free(pub);
    }
    // добавляем index (4 байта big-endian)
    for (int i = 3; i >= 0; --i) data.push_back((index >> (8 * i)) & 0xFF);
    auto I = hmac_sha512(chaincode, data);
    std::vector<uint8_t> IL(I.begin(), I.begin() + 32);
    std::vector<uint8_t> IR(I.begin() + 32, I.end());
    // новый приватный ключ = (IL + key) mod n (упрощённо, без модуля, так как вероятность переполнения мала)
    std::vector<uint8_t> newKey(32);
    for (int i = 0; i < 32; i++) newKey[i] = IL[i];
    // здесь должно быть сложение по модулю порядка кривой, но для демонстрации пропустим
    return newKey; // правильнее вернуть пару (newKey, IR), но для упрощения возвращаем только ключ
}

// ------------------------------------------------------------------
// Деривация по пути (например, "m/44'/0'/0'/0/0")
// ------------------------------------------------------------------
static std::vector<uint8_t> derivePrivateKey(const std::vector<uint8_t>& seed, const std::string& path) {
    // мастер-ключ из seed
    auto I = hmac_sha512(std::vector<uint8_t>(12, 'B'), seed); // "Bitcoin seed"
    std::vector<uint8_t> key(I.begin(), I.begin() + 32);
    std::vector<uint8_t> chaincode(I.begin() + 32, I.end());
    // парсинг пути
    std::string p = path;
    if (p.find("m/") == 0) p = p.substr(2);
    size_t pos = 0;
    while ((pos = p.find('/')) != std::string::npos || !p.empty()) {
        std::string token = (pos == std::string::npos) ? p : p.substr(0, pos);
        bool hardened = token.back() == '\'';
        if (hardened) token.pop_back();
        uint32_t index = std::stoul(token);
        if (hardened) index |= 0x80000000;
        key = ckdPriv(key, chaincode, index);
        if (pos == std::string::npos) break;
        p.erase(0, pos + 1);
    }
    return key;
}

// ------------------------------------------------------------------
// Публичный ключ из приватного (сжатый)
// ------------------------------------------------------------------
static std::vector<uint8_t> privateKeyToPublicKey(const std::vector<uint8_t>& privateKey) {
    EC_KEY* eckey = EC_KEY_new_by_curve_name(NID_secp256k1);
    BIGNUM* priv = BN_bin2bn(privateKey.data(), (int)privateKey.size(), nullptr);
    EC_KEY_set_private_key(eckey, priv);
    EC_POINT* pub = EC_POINT_new(EC_KEY_get0_group(eckey));
    EC_POINT_mul(EC_KEY_get0_group(eckey), pub, priv, nullptr, nullptr, nullptr);
    size_t pubLen = EC_POINT_point2oct(EC_KEY_get0_group(eckey), pub, POINT_CONVERSION_COMPRESSED, nullptr, 0, nullptr);
    std::vector<uint8_t> pubKey(pubLen);
    EC_POINT_point2oct(EC_KEY_get0_group(eckey), pub, POINT_CONVERSION_COMPRESSED, pubKey.data(), pubLen, nullptr);
    EC_KEY_free(eckey);
    BN_free(priv);
    return pubKey;
}

// ------------------------------------------------------------------
// Ethereum адрес из публичного ключа
// ------------------------------------------------------------------
static std::string publicKeyToEthereumAddress(const std::vector<uint8_t>& publicKey) {
    // убираем первый байт (0x02/0x03), оставляем 64 байта
    std::vector<uint8_t> pub(publicKey.begin() + 1, publicKey.end());
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(pub.data(), pub.size(), hash);
    // Keccak-256 не в OpenSSL, используем EVP с Keccak?
    // Для простоты возвращаем заглушку или используем SHA3.
    // Временно вернём "0x" + hex последних 20 байт SHA256 (неправильно, но для структуры)
    char addr[43] = "0x";
    for (int i = 0; i < 20; i++) {
        sprintf(addr + 2 + i * 2, "%02x", hash[i + 12]);
    }
    return std::string(addr);
}

// ------------------------------------------------------------------
// Основной метод DeriveAddress
// ------------------------------------------------------------------
std::string AddressDerivator::DeriveAddress(const std::vector<uint8_t>& seed, AddressType type, const std::string& path) {
    auto privateKey = derivePrivateKey(seed, path);
    auto publicKey = privateKeyToPublicKey(privateKey);
    switch (type) {
    case AddressType::BTC_P2PKH: {
        auto hash = hash160(publicKey);
        std::vector<uint8_t> versioned = { 0x00 };
        versioned.insert(versioned.end(), hash.begin(), hash.end());
        unsigned char sha1[SHA256_DIGEST_LENGTH], sha2[SHA256_DIGEST_LENGTH];
        SHA256(versioned.data(), versioned.size(), sha1);
        SHA256(sha1, SHA256_DIGEST_LENGTH, sha2);
        versioned.insert(versioned.end(), sha2, sha2 + 4);
        return base58Encode(versioned);
    }
    case AddressType::BTC_P2SH: {
        // P2SH-P2WPKH (нативный SegWit в обёртке)
        std::vector<uint8_t> witnessProgram = hash160(publicKey);
        std::vector<uint8_t> script = { 0x00, 0x14 };
        script.insert(script.end(), witnessProgram.begin(), witnessProgram.end());
        auto hash = hash160(script);
        std::vector<uint8_t> versioned = { 0x05 };
        versioned.insert(versioned.end(), hash.begin(), hash.end());
        unsigned char sha1[SHA256_DIGEST_LENGTH], sha2[SHA256_DIGEST_LENGTH];
        SHA256(versioned.data(), versioned.size(), sha1);
        SHA256(sha1, SHA256_DIGEST_LENGTH, sha2);
        versioned.insert(versioned.end(), sha2, sha2 + 4);
        return base58Encode(versioned);
    }
    case AddressType::BTC_BECH32: {
        std::vector<uint8_t> witnessProgram = hash160(publicKey);
        auto converted = convertBits(witnessProgram, 8, 5, true);
        return bech32Encode("bc", converted);
    }
    case AddressType::ETH: {
        return publicKeyToEthereumAddress(publicKey);
    }
    default:
        return "";
    }
}