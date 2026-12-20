// Copyright (c) 2026 The KotaX Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <hash_yespower.h>

extern "C" {
#include <crypto/yespower/yespower.h>
}

uint256 HashYespower(const char* data, size_t len)
{
    static const yespower_params_t params = {
        .version = YESPOWER_1_0,
        .N = 2048,
        .r = 32,
        .pers = nullptr,
        .perslen = 0
    };
    uint256 hash;
    if (yespower_tls(reinterpret_cast<const uint8_t*>(data), len, &params, reinterpret_cast<yespower_binary_t*>(hash.begin()))) {
        hash.SetNull();
    }
    return hash;
}
