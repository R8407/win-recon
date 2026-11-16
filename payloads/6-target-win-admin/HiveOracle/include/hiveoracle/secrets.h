#pragma once
// Offline SAM/SYSTEM secrets (no LSASS, no volume required — works on hive files).

#include <string>
#include <vector>
#include <stdint.h>

struct SamUserHash {
    std::wstring name;
    uint32_t     rid = 0;
    std::string  lm_hash;   // hex 32 or "aad3..." empty
    std::string  nt_hash;   // hex 32
    bool         disabled = false;
};

// Parse offline SYSTEM + SAM hive files; fill users.
// show_hashes: if false, console lines are redacted (***); hashes still in `users`.
// Returns false on parse/crypto failure.
bool secrets_dump_sam(const std::wstring& system_path, const std::wstring& sam_path,
                      std::vector<SamUserHash>& users, std::string& bootkey_hex,
                      bool show_hashes = false);

// SHA256 hex of a file (BCrypt).
bool file_sha256_hex(const std::wstring& path, std::string& out_hex);
