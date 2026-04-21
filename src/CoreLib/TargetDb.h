#pragma once
#include <string>
#include <vector>
#include <sqlite3.h>

namespace CoreLib {
    struct TargetInfo {
        std::string address;
        std::string chain; // "BTC" или "ETH"
        double balance;
    };

    class TargetDb {
    public:
        TargetDb(const std::string& dbPath);
        ~TargetDb();

        bool IsAddressTarget(const std::string& address);
        void AddTarget(const TargetInfo& info);
        void AddTargets(const std::vector<TargetInfo>& targets);
        size_t GetCount() const;

    private:
        sqlite3* db;
        sqlite3_stmt* stmtCheck;
        sqlite3_stmt* stmtInsert;
    };
}