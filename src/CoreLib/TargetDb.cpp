#include "TargetDb.h"
#include <stdexcept>

using namespace CoreLib;

TargetDb::TargetDb(const std::string& dbPath) : db(nullptr), stmtCheck(nullptr), stmtInsert(nullptr) {
    if (sqlite3_open(dbPath.c_str(), &db) != SQLITE_OK) {
        throw std::runtime_error("Cannot open database");
    }

    const char* createSql = R"(
        CREATE TABLE IF NOT EXISTS targets (
            address TEXT PRIMARY KEY,
            chain TEXT,
            balance REAL
        );
        CREATE INDEX IF NOT EXISTS idx_address ON targets(address);
    )";
    char* errMsg = nullptr;
    if (sqlite3_exec(db, createSql, nullptr, nullptr, &errMsg) != SQLITE_OK) {
        std::string error = errMsg;
        sqlite3_free(errMsg);
        throw std::runtime_error("Failed to create table: " + error);
    }

    const char* checkSql = "SELECT 1 FROM targets WHERE address = ? LIMIT 1;";
    if (sqlite3_prepare_v2(db, checkSql, -1, &stmtCheck, nullptr) != SQLITE_OK) {
        throw std::runtime_error("Failed to prepare check statement");
    }

    const char* insertSql = "INSERT OR IGNORE INTO targets (address, chain, balance) VALUES (?, ?, ?);";
    if (sqlite3_prepare_v2(db, insertSql, -1, &stmtInsert, nullptr) != SQLITE_OK) {
        throw std::runtime_error("Failed to prepare insert statement");
    }
}

TargetDb::~TargetDb() {
    if (stmtCheck) sqlite3_finalize(stmtCheck);
    if (stmtInsert) sqlite3_finalize(stmtInsert);
    if (db) sqlite3_close(db);
}

bool TargetDb::IsAddressTarget(const std::string& address) {
    sqlite3_reset(stmtCheck);
    sqlite3_bind_text(stmtCheck, 1, address.c_str(), -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmtCheck);
    return rc == SQLITE_ROW;
}

void TargetDb::AddTarget(const TargetInfo& info) {
    sqlite3_reset(stmtInsert);
    sqlite3_bind_text(stmtInsert, 1, info.address.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmtInsert, 2, info.chain.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_double(stmtInsert, 3, info.balance);
    sqlite3_step(stmtInsert);
}

void TargetDb::AddTargets(const std::vector<TargetInfo>& targets) {
    sqlite3_exec(db, "BEGIN TRANSACTION;", nullptr, nullptr, nullptr);
    for (const auto& t : targets) AddTarget(t);
    sqlite3_exec(db, "COMMIT;", nullptr, nullptr, nullptr);
}

size_t TargetDb::GetCount() const {
    sqlite3_stmt* stmt;
    sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM targets;", -1, &stmt, nullptr);
    size_t count = 0;
    if (sqlite3_step(stmt) == SQLITE_ROW) count = sqlite3_column_int64(stmt, 0);
    sqlite3_finalize(stmt);
    return count;
}