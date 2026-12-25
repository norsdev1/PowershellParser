// Windows side: reading this PC's PowerShell records, or copied files.
#pragma once
#ifndef UNICODE
#define UNICODE
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <string>
#include <vector>
#include "../core/records.hpp"

std::wstring widen(const std::string& s);
std::string narrow(const std::wstring& s);

struct Loaded {
    std::vector<ps::Record> records;
    std::vector<uint64_t> logTimes;          // time of every PowerShell event that was read, sorted
    std::vector<std::wstring> notes;         // things that could not be read
    std::wstring error;
};
struct Profile { std::wstring user, home, desktop, documents, downloads, appdata; };
std::vector<Profile> profiles();
std::wstring historyFolder(const Profile& p);

Loaded loadPC();
Loaded loadPath(const std::wstring& path);   // .evtx, history, transcript or script file, a folder, or a .zip
