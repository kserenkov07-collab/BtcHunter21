#pragma once
#include <string>
#include <vector>
#include <cstdint>

namespace CoreLib {

    enum class AddressType {
        BTC_P2PKH,      // 1...
        BTC_P2SH,       // 3...
        BTC_BECH32,     // bc1...
        ETH
    };

    class AddressDerivator {
    public:
        // Получить адрес из BIP39 seed и пути деривации
        static std::string DeriveAddress(const std::vector<uint8_t>& seed, AddressType type, const std::string& path);

    private:
        static std::vector<uint8_t> HMAC_SHA512(const std::vector<uint8_t>& key, const std::vector<uint8_t>& data);
        static std::vector<uint8_t> CKDPriv(const std::vector<uint8_t>& key, const std::vector<uint8_t>& chaincode, uint32_t index);
        static std::vector<uint8_t> Hash160(const std::vector<uint8_t>& data);
        static std::string Base58Encode(const std::vector<uint8_t>& data);
        static std::string Bech32Encode(const std::string& hrp, const std::vector<uint8_t>& data);
        static std::vector<uint8_t> ConvertBits(const std::vector<uint8_t>& data, int fromBits, int toBits, bool pad);
    };

}