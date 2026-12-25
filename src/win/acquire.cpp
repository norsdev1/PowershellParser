#include "events.h"
#include <sddl.h>
#include <algorithm>
#include <filesystem>
#include <map>
#include <set>

std::wstring widen(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()), nullptr, 0);
    std::wstring w(n, 0);
    MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()), &w[0], n);
    return w;
}
std::string narrow(const std::wstring& w) {
    if (w.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), int(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(n, 0);
    WideCharToMultiByte(CP_UTF8, 0, w.data(), int(w.size()), &s[0], n, nullptr, nullptr);
    return s;
}
static std::wstring low(std::wstring s) { if (!s.empty()) CharLowerBuffW(&s[0], (DWORD)s.size()); return s; }
static uint64_t u64(const FILETIME& f) { return (uint64_t)f.dwHighDateTime << 32 | f.dwLowDateTime; }
static bool ends(const std::wstring& s, const wchar_t* e) { size_t n = wcslen(e); return s.size() >= n && s.compare(s.size() - n, n, e) == 0; }
static std::wstring leaf(const std::wstring& p) { return p.substr(p.find_last_of(L"\\/") + 1); }

static const size_t MAX_SCRIPT = 5u << 20, MAX_TEXT_FILE = 64u << 20;
static const wchar_t* EVENTS = L"*[System[(EventID=4104 or EventID=4103 or EventID=400 or EventID=403 or EventID=600 or EventID=800)]]";
static const size_t MAX_EVENTS = 300000;

static bool readFile(const std::wstring& path, size_t limit, std::string& out, uint64_t* written, DWORD* error = nullptr) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) { if (error) *error = GetLastError(); return false; }
    FILETIME w{}; GetFileTime(h, nullptr, nullptr, &w); if (written) *written = u64(w);
    LARGE_INTEGER size{}; GetFileSizeEx(h, &size);
    if (size.QuadPart > (LONGLONG)limit) {           // the newest text is at the end
        LARGE_INTEGER at; at.QuadPart = size.QuadPart - (LONGLONG)limit; SetFilePointerEx(h, at, nullptr, FILE_BEGIN);
    }
    out.resize((size_t)std::min<LONGLONG>(size.QuadPart, (LONGLONG)limit));
    DWORD got = 0; size_t n = 0;
    while (n < out.size() && ReadFile(h, &out[n], (DWORD)std::min<size_t>(out.size() - n, 1u << 20), &got, nullptr) && got) n += got;
    out.resize(n);
    CloseHandle(h);
    return true;
}

// Calls each(path, file) for the files under dir. Links are not followed, files that are only in the cloud are left out.
template <class F> static void walk(const std::wstring& dir, int depth, F&& each) {
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        std::wstring n = fd.cFileName, p = dir + L"\\" + n;
        if (n == L"." || n == L"..") continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            bool link = (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && (fd.dwReserved0 == IO_REPARSE_TAG_SYMLINK || fd.dwReserved0 == IO_REPARSE_TAG_MOUNT_POINT);
            if (depth > 0 && !link && n != L"node_modules" && n != L".git") walk(p, depth - 1, each);
        } else if (!(fd.dwFileAttributes & (0x00400000 | FILE_ATTRIBUTE_OFFLINE))) each(p, fd);   // 0x400000: RECALL_ON_DATA_ACCESS
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

// ------------------------------------------------------------ users
static std::wstring regText(HKEY root, const std::wstring& key, const wchar_t* val) {
    wchar_t b[2048]; DWORD sz = sizeof(b);
    return RegGetValueW(root, key.c_str(), val, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, nullptr, b, &sz) == ERROR_SUCCESS ? b : L"";
}
static std::wstring expand(std::wstring s, const std::wstring& home) {
    static const std::wstring var = L"%userprofile%";
    size_t p = low(s).find(var);
    if (p != std::wstring::npos) s = s.substr(0, p) + home + s.substr(p + var.size());
    wchar_t b[2048]; DWORD n = ExpandEnvironmentStringsW(s.c_str(), b, 2048);
    return n && n <= 2048 ? b : s;
}
std::vector<Profile> profiles() {
    std::vector<Profile> out;
    const std::wstring list = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList";
    HKEY k;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, list.c_str(), 0, KEY_READ, &k) != ERROR_SUCCESS) return out;
    wchar_t sid[256]; DWORD n = 256;
    for (DWORD i = 0; RegEnumKeyExW(k, i, sid, &n, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS; i++, n = 256) {
        Profile p; p.home = expand(regText(HKEY_LOCAL_MACHINE, list + L"\\" + sid, L"ProfileImagePath"), L"");
        if (p.home.empty()) continue;
        p.user = leaf(p.home);
        // folders can be moved (OneDrive); a user who is not logged on has no loaded registry, so the usual places are used
        auto folder = [&](const wchar_t* val, const wchar_t* usual) {
            std::wstring f = regText(HKEY_USERS, std::wstring(sid) + L"\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders", val);
            f = f.empty() ? p.home + usual : expand(f, p.home);
            return f.compare(0, 2, L"\\\\") == 0 ? p.home + usual : f;      // not over the network
        };
        p.desktop = folder(L"Desktop", L"\\Desktop"); p.documents = folder(L"Personal", L"\\Documents");
        p.downloads = folder(L"{374DE290-123F-4565-9164-39C4925E467B}", L"\\Downloads"); p.appdata = folder(L"AppData", L"\\AppData\\Roaming");
        out.push_back(p);
    }
    RegCloseKey(k);
    return out;
}
std::wstring historyFolder(const Profile& p) { return p.appdata + L"\\Microsoft\\Windows\\PowerShell\\PSReadLine"; }

static std::string accountName(const std::string& id) {
    static std::map<std::string, std::string> cache;         // only the loading thread comes here
    if (id.compare(0, 4, "S-1-") != 0) return id.substr(id.find_last_of('\\') + 1);
    auto it = cache.find(id);
    if (it != cache.end()) return it->second;
    std::string name = id; PSID sid = nullptr;
    if (ConvertStringSidToSidW(widen(id).c_str(), &sid)) {
        wchar_t n[256], d[256]; DWORD nl = 256, dl = 256; SID_NAME_USE use;
        if (LookupAccountSidW(nullptr, sid, n, &nl, d, &dl, &use)) name = narrow(n);
        LocalFree(sid);
    }
    return cache[id] = name;
}

// ------------------------------------------------------------ loading
struct Loader {
    Loaded out; ps::EventCollector events; bool lookup = true; int scripts = 0; bool scriptsCut = false;

    void log(const std::wstring& name, bool file, bool wanted) {
        EventQuery q = readEvents(name, file, EVENTS, MAX_EVENTS, [&](ps::Event e) { out.logTimes.push_back(e.time); if (lookup || e.sid.size() < 13) e.sid = accountName(e.sid); events.add(e); });
        std::wstring n = file ? leaf(name) : name;
        if (!q.ok && (wanted || file) ) out.notes.push_back(n + (q.error == ERROR_EVT_CHANNEL_NOT_FOUND ? L": this log does not exist" : L": could not be read (error " + std::to_wstring(q.error) + L")"));
        else if (q.ok && q.error) out.notes.push_back(n + L": only a part could be read (error " + std::to_wstring(q.error) + L")");
        if (q.cut) out.notes.push_back(n + L": only the newest " + std::to_wstring(MAX_EVENTS) + L" events were read");
    }
    void addAll(std::vector<ps::Record> v) { for (auto& r : v) out.records.push_back(std::move(r)); }
    void failed(const std::wstring& p, DWORD e) { out.notes.push_back(leaf(p) + L": could not be read (error " + std::to_wstring(e) + L")"); }
    void history(const std::wstring& p, const std::wstring& user) {
        std::string b; uint64_t w = 0; DWORD e = 0;
        if (readFile(p, MAX_TEXT_FILE, b, &w, &e)) addAll(ps::parseHistory(b, narrow(p), narrow(user), w)); else failed(p, e);
    }
    void transcript(const std::wstring& p) {
        std::string b; DWORD e = 0;
        if (!readFile(p, MAX_TEXT_FILE, b, nullptr, &e)) { failed(p, e); return; }
        for (auto& r : ps::parseTranscript(b, narrow(p))) {
            FILETIME l{ (DWORD)r.time, (DWORD)(r.time >> 32) }, u{}; SYSTEMTIME a, z;
            if (FileTimeToSystemTime(&l, &a) && TzSpecificLocalTimeToSystemTime(nullptr, &a, &z) && SystemTimeToFileTime(&z, &u)) r.time = u64(u);
            r.user = accountName(r.user);
            out.records.push_back(std::move(r));
        }
    }
    void script(const std::wstring& p, const std::wstring& user) {
        if (scripts >= 3000) { scriptsCut = true; return; }
        ps::Record r; r.source = ps::Source::File; r.script = r.origin = narrow(p); r.user = narrow(user);
        std::string b; DWORD e = 0;
        if (!readFile(p, MAX_SCRIPT, b, &r.time, &e)) { failed(p, e); return; }
        r.text = ps::toUtf8(b); scripts++;
        if (r.text.empty()) r.text = "(empty file)";
        out.records.push_back(std::move(r));
    }
    static bool isScript(const std::wstring& n) { return ends(n, L".ps1") || ends(n, L".psm1") || ends(n, L".psd1"); }
    static bool isHistory(const std::wstring& n) { return ends(n, L"_history.txt"); }
    static bool isTranscriptName(const std::wstring& n) { return n.compare(0, 21, L"powershell_transcript") == 0 && ends(n, L".txt"); }

    Loaded finish() {
        addAll(events.finish());
        std::sort(out.logTimes.begin(), out.logTimes.end());
        for (auto& r : out.records) r.user = r.user.substr(r.user.find_last_of('\\') + 1);     // PC\name -> name
        out.records = ps::mergeRepeats(std::move(out.records));
        std::map<std::string, uint64_t> logged;
        for (auto& r : out.records) if (r.source == ps::Source::Script || r.source == ps::Source::Command) { auto& t = logged[r.text]; t = std::max(t, r.time); }
        for (auto& r : out.records) if (r.source == ps::Source::History) { auto it = logged.find(r.text); if (it != logged.end()) r.logged = it->second; }
        if (scriptsCut) out.notes.push_back(L"Only the first 3000 script files were read");
        return std::move(out);
    }
};

Loaded loadPC() {
    Loader l;
    l.log(L"Microsoft-Windows-PowerShell/Operational", false, true);
    l.log(L"PowerShellCore/Operational", false, false);          // only exists with PowerShell 7
    l.log(L"Windows PowerShell", false, true);
    std::set<std::wstring> seen;                                  // folders can lie inside each other
    auto once = [&](const std::wstring& p) { return seen.insert(low(p)).second; };
    auto scan = [&](const std::wstring& dir, int depth, const std::wstring& user) {
        walk(dir, depth, [&](const std::wstring& p, const WIN32_FIND_DATAW&) {
            std::wstring n = low(leaf(p));
            if (Loader::isTranscriptName(n)) { if (once(p)) l.transcript(p); }
            else if (Loader::isScript(n) && n.compare(0, 20, L"__psscriptpolicytest") != 0 && once(p)) l.script(p, user);   // PowerShell writes the policy tests itself
        });
    };
    auto transcripts = [&](HKEY root, const std::wstring& pre, const std::wstring& home) {
        for (const wchar_t* k : { L"Microsoft\\Windows\\PowerShell\\Transcription", L"Microsoft\\PowerShellCore\\Transcription" }) {
            std::wstring d = expand(regText(root, pre + L"Software\\Policies\\" + k, L"OutputDirectory"), home);
            if (d.size() > 2 && d[1] == L':') scan(d, 2, L"");
        }
    };
    transcripts(HKEY_LOCAL_MACHINE, L"", L"");
    for (auto& p : profiles()) {
        walk(historyFolder(p), 0, [&](const std::wstring& f, const WIN32_FIND_DATAW&) { if (Loader::isHistory(low(leaf(f))) && once(f)) l.history(f, p.user); });
        for (auto& d : { p.desktop, p.downloads, p.documents, p.home + L"\\AppData\\Local\\Temp", p.appdata + L"\\Microsoft\\Windows\\PowerShell" }) scan(d, 3, p.user);
        scan(p.home, 0, p.user);
    }
    wchar_t sys[MAX_PATH] = L""; GetSystemDirectoryW(sys, MAX_PATH);
    for (auto& d : { std::wstring(sys) + L"\\WindowsPowerShell\\v1.0", expand(L"%PUBLIC%", L""), expand(L"%SystemDrive%\\", L""), expand(L"%ProgramFiles%\\PowerShell\\7", L"") }) scan(ends(d, L"\\") ? d.substr(0, d.size() - 1) : d, 0, L"");
    return l.finish();
}

static bool unpack(const std::wstring& zip, const std::wstring& to, std::wstring& err) {     // tar.exe is part of Windows 10 and 11
    wchar_t sys[MAX_PATH] = L""; GetSystemDirectoryW(sys, MAX_PATH);
    std::wstring exe = std::wstring(sys) + L"\\tar.exe", cmd = L"\"" + exe + L"\" -xf \"" + zip + L"\" -C \"" + to + L"\"";
    STARTUPINFOW si{}; si.cb = sizeof(si); PROCESS_INFORMATION pi{};
    if (!CreateProcessW(exe.c_str(), &cmd[0], nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) { err = L"The .zip could not be opened (error " + std::to_wstring(GetLastError()) + L")"; return false; }
    WaitForSingleObject(pi.hProcess, INFINITE);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return true;      // a damaged .zip can still give some files; an empty result is reported by the caller
}

Loaded loadPath(const std::wstring& path) {
    Loader l; l.lookup = false;                                   // the accounts belong to another PC
    std::wstring root = path, temp, name = low(leaf(path));
    DWORD at = GetFileAttributesW(path.c_str());
    if (at == INVALID_FILE_ATTRIBUTES) { l.out.error = L"Not found: " + path; return std::move(l.out); }
    std::error_code ec;
    if (ends(name, L".zip")) {
        wchar_t t[MAX_PATH] = L""; GetTempPathW(MAX_PATH, t);
        temp = std::wstring(t) + L"PowerShellParser-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
        if (!CreateDirectoryW(temp.c_str(), nullptr) || !unpack(path, temp, l.out.error)) {
            if (l.out.error.empty()) l.out.error = L"The .zip could not be unpacked";
            std::filesystem::remove_all(temp, ec); return std::move(l.out);
        }
        root = temp; at = FILE_ATTRIBUTE_DIRECTORY;
    }
    bool dir = at & FILE_ATTRIBUTE_DIRECTORY;
    int used = 0;
    auto one = [&](const std::wstring& p) {
        std::wstring n = low(leaf(p)), user = widen(ps::userFromPath(narrow(dir ? p.substr(root.size()) : p)));   // not the user of the folder it was copied to
        if (ends(n, L".evtx")) { if (dir && n.find(L"powershell") == std::wstring::npos) return; l.log(p, true, true); }
        else if (Loader::isHistory(n)) l.history(p, user);
        else if (Loader::isTranscriptName(n)) l.transcript(p);
        else if (Loader::isScript(n)) l.script(p, user);
        else if (!dir) {                                          // a single file with another name: look inside
            std::string b; readFile(p, 4096, b, nullptr);
            if (ps::isTranscript(b)) l.transcript(p); else if (ends(n, L".txt")) l.history(p, user); else l.script(p, user);
        } else return;
        used++;
    };
    if (dir) walk(root, 24, [&](const std::wstring& p, const WIN32_FIND_DATAW&) { one(p); }); else one(path);
    Loaded out = l.finish();
    if (!used) out.error = L"No PowerShell files were found there (event logs, history, transcripts or scripts).";
    if (!temp.empty()) {
        std::string a = narrow(temp), b = narrow(path);
        for (auto& r : out.records) for (auto* s : { &r.origin, &r.script }) if (s->compare(0, a.size(), a) == 0) *s = b + s->substr(a.size());
        std::filesystem::remove_all(temp, ec);
    }
    return out;
}
