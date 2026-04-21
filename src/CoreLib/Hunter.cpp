#include "Hunter.h"
#include "TargetDb.h"
#include "Bip39Generator.h"
#include "AddressDerivator.h"
#include <memory>

using namespace CoreLib;

Hunter::Hunter() = default;
Hunter::~Hunter() { Stop(); }

void Hunter::SetFoundCallback(FoundCallback cb) {
    foundCallback = cb;
}

bool Hunter::Start(const std::string& dbPath, int threadCount, int addressTypesMask) {
    if (running) return false;
    running = true;

    for (int i = 0; i < threadCount; ++i) {
        workers.emplace_back(&Hunter::WorkerLoop, this, dbPath, addressTypesMask);
    }
    return true;
}

void Hunter::Stop() {
    running = false;
    for (auto& t : workers) {
        if (t.joinable()) t.join();
    }
    workers.clear();
}

void Hunter::WorkerLoop(const std::string& dbPath, int addressTypesMask) {
    TargetDb localDb(dbPath);

    while (running) {
        std::string mnemonic = Bip39Generator::GenerateMnemonic();
        std::vector<uint8_t> seed = Bip39Generator::MnemonicToSeed(mnemonic);

        // Проверяем BTC P2PKH
        if (addressTypesMask & 1) {
            std::string address = AddressDerivator::DeriveAddress(seed, AddressType::BTC_P2PKH, "m/44'/0'/0'/0/0");
            if (localDb.IsAddressTarget(address)) {
                if (foundCallback) {
                    // TODO: получить приватный ключ в WIF
                    foundCallback(mnemonic.c_str(), address.c_str(), "TODO_PRIVATE_KEY");
                }
            }
        }
        // BTC P2SH (BIP49)
        if (addressTypesMask & 2) {
            std::string address = AddressDerivator::DeriveAddress(seed, AddressType::BTC_P2SH, "m/49'/0'/0'/0/0");
            if (localDb.IsAddressTarget(address)) {
                if (foundCallback) foundCallback(mnemonic.c_str(), address.c_str(), "TODO_PRIVATE_KEY");
            }
        }
        // BTC Bech32 (BIP84)
        if (addressTypesMask & 4) {
            std::string address = AddressDerivator::DeriveAddress(seed, AddressType::BTC_BECH32, "m/84'/0'/0'/0/0");
            if (localDb.IsAddressTarget(address)) {
                if (foundCallback) foundCallback(mnemonic.c_str(), address.c_str(), "TODO_PRIVATE_KEY");
            }
        }
        // Ethereum (m/44'/60'/0'/0/0)
        if (addressTypesMask & 8) {
            std::string address = AddressDerivator::DeriveAddress(seed, AddressType::ETH, "m/44'/60'/0'/0/0");
            if (localDb.IsAddressTarget(address)) {
                if (foundCallback) foundCallback(mnemonic.c_str(), address.c_str(), "TODO_PRIVATE_KEY");
            }
        }

        ++checkedCount;
    }
}