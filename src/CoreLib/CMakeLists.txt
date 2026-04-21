add_library(CoreLib SHARED
    Bip39Generator.cpp
    TargetDb.cpp
    AddressDerivator.cpp
    Hunter.cpp
 "AddressDerivator.h" "AddressDerivator.cpp" "Hunter.h" "Hunter.cpp")

target_include_directories(CoreLib PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

find_package(OpenSSL REQUIRED)
find_package(SQLite3 REQUIRED)
find_package(nlohmann_json REQUIRED)

target_link_libraries(CoreLib PUBLIC 
    OpenSSL::SSL 
    OpenSSL::Crypto 
    SQLite::SQLite3 
    nlohmann_json::nlohmann_json
)

target_compile_features(CoreLib PUBLIC cxx_std_17)