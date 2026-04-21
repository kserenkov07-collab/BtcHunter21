#pragma once
#include <string>
#include <vector>
#include <cstdint>

namespace CoreLib {
    class Bip39Generator {
    public:
        // Генерация 12-словной мнемоники
        static std::string GenerateMnemonic();
        // Преобразование мнемоники в BIP39 seed (64 байта)
        static std::vector<uint8_t> MnemonicToSeed(const std::string& mnemonic, const std::string& passphrase = "");

    private:
        static std::vector<uint8_t> GenerateEntropy(size_t bits);
        static std::string EntropyToMnemonic(const std::vector<uint8_t>& entropy);
        static void LoadWordList();
        static std::vector<std::string> WordList;
    };
}