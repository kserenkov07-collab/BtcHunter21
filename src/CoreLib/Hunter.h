#pragma once
#include <atomic>
#include <thread>
#include <functional>
#include <string>
#include <vector>

namespace CoreLib {

    class TargetDb;

    class Hunter {
    public:
        // Тип callback-функции при нахождении совпадения (мнемоника, адрес, приватный ключ)
        using FoundCallback = void(*)(const char* mnemonic, const char* address, const char* privateKey);

        Hunter();
        ~Hunter();

        // Установить callback, который будет вызываться из любого потока при нахождении
        void SetFoundCallback(FoundCallback cb);

        // Запустить охоту с указанием пути к БД и количества потоков
        bool Start(const std::string& dbPath, int threadCount, int addressTypesMask);

        // Остановить охоту
        void Stop();

        // Получить текущее количество проверенных сидов
        uint64_t GetCheckedCount() const { return checkedCount.load(); }

    private:
        void WorkerLoop(const std::string& dbPath, int addressTypesMask);

        std::atomic<bool> running{ false };
        std::atomic<uint64_t> checkedCount{ 0 };
        std::vector<std::thread> workers;
        FoundCallback foundCallback = nullptr;
    };

}