// "PowerShell Bypass" checks: signs that PowerShell's records were deleted, or kept from being written.
#pragma once
#include "common.h"
#include "events.h"
#include <winioctl.h>
#include <set>

struct Check { int status = 0; std::wstring name, result, detail; };   // status: 0 OK, 1 FAIL, 2 WARN
struct RecordFacts { std::vector<uint64_t> logTimes; std::vector<std::wstring> cleaning, oldEngine; };   // from the loaded list
static const ULONGLONG DAY = 864000000000ULL, MINUTE = 600000000ULL;   // in FILETIME units
static const wchar_t *LOG_OP = L"Microsoft-Windows-PowerShell/Operational", *LOG_CLASSIC = L"Windows PowerShell";
static const wchar_t* TWEAK_NOTE = L"\nTweak and debloat programs also do this, so it is not proof by itself.";

static bool RegDword(const std::wstring& key, const wchar_t* val, DWORD& out) {
    DWORD sz = sizeof(out);
    return RegGetValueW(HKEY_LOCAL_MACHINE, key.c_str(), val, RRF_RT_REG_DWORD, nullptr, &out, &sz) == ERROR_SUCCESS;
}
static ULONGLONG WindowsInstallTime() {   // a big Windows update counts as an install too
    DWORD t = 0;
    return RegDword(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"InstallDate", t) && t ? (t + 11644473600ULL) * 10000000ULL : 0;
}

// ---------- change journal of the Windows drive
struct Journal { bool ok = false; DWORD error = 0; ULONGLONG first = 0; int history = 0, logs = 0, emptied = 0; std::wstring historyList, logList; std::vector<ULONGLONG> starts; };
static Journal ReadJournal() {
    Journal j;
    wchar_t win[MAX_PATH] = L"C:\\Windows"; GetWindowsDirectoryW(win, MAX_PATH);
    HANDLE hv = CreateFileW((L"\\\\.\\" + std::wstring(win, 2)).c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    USN_JOURNAL_DATA jd{}; DWORD br = 0;
    if (hv == INVALID_HANDLE_VALUE || !DeviceIoControl(hv, FSCTL_QUERY_USN_JOURNAL, nullptr, 0, &jd, sizeof(jd), &br, nullptr)) {
        j.error = GetLastError();
        if (hv != INVALID_HANDLE_VALUE) CloseHandle(hv);
        return j;
    }
    READ_USN_JOURNAL_DATA rd{}; rd.StartUsn = jd.FirstUsn; rd.ReasonMask = 0xFFFFFFFF; rd.UsnJournalID = jd.UsnJournalID;
    std::vector<BYTE> buf(1 << 20);
    std::set<std::pair<ULONGLONG, int>> seen;      // (file id, what happened): one change is written more than once
    auto note = [&](std::wstring& list, int& n, const USN_RECORD* r, const std::wstring& name, int what, const wchar_t* text) {
        if (!seen.insert({ r->FileReferenceNumber, what }).second) return;
        if (++n <= 200) list += L"    " + FmtTime((ULONGLONG)r->TimeStamp.QuadPart) + L"  " + name + text + L"\n";
    };
    while (DeviceIoControl(hv, FSCTL_READ_USN_JOURNAL, &rd, sizeof(rd), buf.data(), (DWORD)buf.size(), &br, nullptr) && br > sizeof(USN)) {
        USN next = *(USN*)buf.data();
        for (DWORD off = sizeof(USN); off + sizeof(USN_RECORD) <= br;) {
            auto* r = (USN_RECORD*)(buf.data() + off);
            if (r->RecordLength == 0 || off + r->RecordLength > br) break;
            if (r->MajorVersion == 2) {
                if (!j.first) j.first = (ULONGLONG)r->TimeStamp.QuadPart;
                std::wstring name((const wchar_t*)((const BYTE*)r + r->FileNameOffset), r->FileNameLength / 2), n = Lower(name);
                bool gone = r->Reason & USN_REASON_FILE_DELETE, moved = r->Reason & USN_REASON_RENAME_OLD_NAME, cut = r->Reason & USN_REASON_DATA_TRUNCATION;
                bool history = n == L"consolehost_history.txt" || n == L"visual studio code host_history.txt" || n == L"windows powershell ise host_history.txt" || n == L"psreadline";
                bool log = n == L"windows powershell.evtx" || n == L"microsoft-windows-powershell%4operational.evtx" || n == L"powershellcore%4operational.evtx";
                if ((history || log) && (gone || moved)) note(history ? j.historyList : j.logList, history ? j.history : j.logs, r, name, moved, moved ? L" was renamed or moved away" : L" was deleted");
                else if (history && cut) note(j.historyList, j.emptied, r, name, 2, L" was emptied or shortened");
                else if ((r->Reason & USN_REASON_FILE_CREATE) && n.compare(0, 20, L"__psscriptpolicytest") == 0 && n.size() > 4 && n.compare(n.size() - 4, 4, L".ps1") == 0) {
                    ULONGLONG t = (ULONGLONG)r->TimeStamp.QuadPart;
                    if (j.starts.empty() || t > j.starts.back() + 2 * MINUTE / 60) j.starts.push_back(t);
                }
            }
            off += r->RecordLength;
        }
        if (next == rd.StartUsn) break;
        rd.StartUsn = next;
    }
    CloseHandle(hv);
    j.ok = true;
    return j;
}
static bool NoJournal(const Journal& j, Check& c) {
    if (j.ok) return false;
    bool off = j.error == ERROR_JOURNAL_NOT_ACTIVE;
    c.status = 2; c.result = off ? L"Journal is off" : L"Could not check";
    c.detail = off ? L"The change journal of the Windows drive is turned off, so deletions cannot be seen." : Fmt(L"The change journal could not be read (error %lu).", j.error);
    return true;
}
static std::wstring Reach(const Journal& j) { return j.first ? L"\nThe change journal goes back to " + FmtTime(j.first) + L". Older changes are not visible." : L""; }

static Check HistoryDeletedCheck(const Journal& j) {
    Check c; c.name = L"History file deleted";
    if (NoJournal(j, c)) return c;
    c.status = j.history ? 1 : j.emptied ? 2 : 0;
    c.result = j.history ? Fmt(L"%d found", j.history) : j.emptied ? L"Emptied or shortened" : L"No";
    c.detail = (j.historyList.empty() ? L"No deleted PowerShell history file in the change journal.\n" : L"Changes to files with the name of a PowerShell history file, in any folder:\n" + j.historyList) + Reach(j);
    return c;
}
static Check LogDeletedCheck(const Journal& j) {
    Check c; c.name = L"Event log file deleted";
    if (NoJournal(j, c)) return c;
    c.status = j.logs ? 1 : 0; c.result = j.logs ? Fmt(L"%d found", j.logs) : L"No";
    c.detail = (j.logs ? j.logList : L"No deleted PowerShell event log file in the change journal.\n") + Reach(j);
    return c;
}

// ---------- history files of the users
static Check HistoryFileCheck() {
    Check c; c.name = L"History file missing";
    int missing = 0, users = 0;
    for (auto& p : profiles()) {
        if (GetFileAttributesW((p.home + L"\\NTUSER.DAT").c_str()) == INVALID_FILE_ATTRIBUTES || Lower(p.home).find(L"\\windows\\") != std::wstring::npos) continue;   // services
        users++;
        std::wstring f = historyFolder(p) + L"\\ConsoleHost_history.txt";
        WIN32_FILE_ATTRIBUTE_DATA a{};
        if (!GetFileAttributesExW(f.c_str(), GetFileExInfoStandard, &a)) { DWORD e = GetLastError(); missing++; c.detail += p.user + (e == ERROR_ACCESS_DENIED ? L": no access\n" : L": no history file\n"); continue; }
        bool empty = !a.nFileSizeLow && !a.nFileSizeHigh, locked = a.dwFileAttributes & FILE_ATTRIBUTE_READONLY;
        if (empty || locked) { missing++; c.status = 1; }
        c.detail += p.user + L": " + (empty ? L"the file is empty" : locked ? L"the file is read-only, so nothing new is saved" : Fmt(L"%llu bytes", (unsigned long long)a.nFileSizeHigh << 32 | a.nFileSizeLow)) +
                    L"\n    created " + FmtTime(FtToU(a.ftCreationTime)) + L", last written " + FmtTime(FtToU(a.ftLastWriteTime)) + L"\n";
    }
    if (c.status == 0 && (missing || !users)) c.status = 2;
    c.result = !users ? L"No user found" : c.status == 1 ? L"Empty or read-only" : missing ? Fmt(L"%d of %d users", missing, users) : L"No";
    if (missing) c.detail += L"\nA user who never typed a command in a PowerShell window has no history file either.";
    return c;
}

// ---------- event logs
static Check ClearedCheck() {
    Check c; c.name = L"Event log cleared";
    int ours = 0, others = 0; std::wstring list, rest;
    auto add = [&](const ps::Event& e) {
        std::wstring name = e.id == 1102 ? L"Security" : widen(e.get("Channel")), by = widen(e.get("SubjectUserName"));
        bool ps = Lower(name).find(L"powershell") != std::wstring::npos;
        std::wstring line = L"    " + FmtTime(e.time) + L"  " + name + (by.empty() ? L"" : L", by " + by) + L"\n";
        if (ps) { ours++; list += line; } else if (++others <= 100) rest += line;
    };
    EventQuery a = readEvents(L"System", false, L"*[System[Provider[@Name='Microsoft-Windows-Eventlog'] and EventID=104]]", 500, add);
    EventQuery b = readEvents(L"Security", false, L"*[System[Provider[@Name='Microsoft-Windows-Eventlog'] and EventID=1102]]", 500, add);
    c.status = ours ? 1 : others || !a.ok ? 2 : 0;
    c.result = ours ? Fmt(L"PowerShell log cleared %d time(s)", ours) : others ? Fmt(L"%d other log(s) cleared", others) : a.ok ? L"No" : L"Could not check";
    if (ours) c.detail = L"PowerShell logs:\n" + list;
    if (others) c.detail += L"Other logs:\n" + rest;
    if (!a.ok) c.detail += Fmt(L"The System log could not be read (error %lu).\n", a.error);
    if (!b.ok) c.detail += Fmt(L"The Security log could not be read (error %lu).\n", b.error);
    if (c.detail.empty()) c.detail = L"The System and Security logs have no record of a cleared log.\n";
    c.detail += L"\nClearing the System log also removes older records of this kind.";
    return c;
}
struct LogState { bool ok = false, enabled = false, known = false; ULONGLONG size = 0, max = 0, oldest = 0; DWORD error = 0; bool full() const { return max && size >= max / 10 * 9; } };
static LogState StateOf(const wchar_t* log) {
    LogState s; EVT_VARIANT v[4]; DWORD used = 0;
    EVT_HANDLE h = EvtOpenChannelConfig(nullptr, log, 0);
    if (!h) { s.error = GetLastError(); return s; }
    s.ok = true;
    if (EvtGetChannelConfigProperty(h, EvtChannelConfigEnabled, 0, sizeof(v), v, &used)) { s.enabled = v[0].BooleanVal; s.known = true; }
    if (EvtGetChannelConfigProperty(h, EvtChannelLoggingConfigMaxSize, 0, sizeof(v), v, &used)) s.max = v[0].UInt64Val;
    EvtClose(h);
    if ((h = EvtOpenLog(nullptr, log, EvtOpenChannelPath))) {
        if (EvtGetLogInfo(h, EvtLogFileSize, sizeof(v), v, &used)) s.size = v[0].UInt64Val;
        EvtClose(h);
    }
    if ((h = EvtQuery(nullptr, log, L"*", EvtQueryChannelPath | EvtQueryForwardDirection))) {
        EVT_HANDLE e; DWORD got = 0;
        if (EvtNext(h, 1, &e, 5000, 0, &got) && got) {
            std::vector<wchar_t> b(262144); DWORD n = 0;
            if (EvtRender(nullptr, e, EvtRenderEventXml, DWORD(b.size() * 2), b.data(), &used, &n)) s.oldest = ps::parseEvent(narrow(b.data())).time;
            EvtClose(e);
        }
        EvtClose(h);
    }
    return s;
}
static Check LogOffCheck(const LogState& op, const LogState& classic) {
    Check c; c.name = L"Event log turned off";
    auto one = [&](const wchar_t* n, const LogState& s) {
        c.detail += std::wstring(n) + L"\n    ";
        if (!s.ok) { c.status = 1; c.result = L"Log is missing"; c.detail += Fmt(L"the log could not be opened (error %lu)\n", s.error); return; }
        if (!s.known) { if (!c.status) { c.status = 2; c.result = L"Could not check"; } c.detail += L"the settings of the log could not be read\n"; return; }
        if (!s.enabled) { c.status = 1; c.result = L"Turned off"; }
        bool tiny = s.max && s.max <= 1048576;          // 1 MB is the smallest Windows allows, 15 MB the default
        if (tiny && !c.status) { c.status = 2; c.result = L"Very small log"; }
        c.detail += std::wstring(s.enabled ? L"on" : L"OFF") + Fmt(L", %llu KB used of %llu KB", s.size / 1024, s.max / 1024) + (tiny ? L" - older events are overwritten quickly\n" : L"\n");
    };
    one(LOG_OP, op); one(LOG_CLASSIC, classic);
    if (!c.status) c.result = L"No";
    return c;
}
static Check LogStartCheck(const LogState& op, const LogState& classic, ULONGLONG installed) {
    Check c; c.name = L"Event log starts late";
    auto one = [&](const wchar_t* n, const LogState& s) {
        c.detail += std::wstring(n) + L"\n    oldest event " + FmtTime(s.oldest) + (s.full() ? L", the log is full so older events were overwritten\n" : L"\n");
        if (!s.ok || s.full() || !installed) return;
        if (!s.oldest || s.oldest > installed + 7 * DAY) { c.status = 2; c.result = s.oldest ? L"Yes" : L"Log is empty"; }
    };
    one(LOG_OP, op); one(LOG_CLASSIC, classic);
    c.detail += L"\nWindows installed: " + (installed ? FmtTime(installed) : L"unknown");
    if (c.status) c.detail += L"\n\nThe log still has room, but its first event is much newer than Windows.\nIt was cleared, or PowerShell was not used before.";
    else c.result = L"No";
    return c;
}
static Check MissingStartsCheck(const Journal& j, const RecordFacts& f, const LogState& classic) {
    Check c; c.name = L"Starts missing from the log";
    if (NoJournal(j, c)) return c;
    int total = 0, missing = 0; std::wstring list;
    for (ULONGLONG t : j.starts) {
        if (classic.full() && t < classic.oldest) continue;          // overwritten by newer events
        total++;
        auto it = std::lower_bound(f.logTimes.begin(), f.logTimes.end(), (uint64_t)(t - 2 * MINUTE));
        if (it != f.logTimes.end() && *it <= t + 2 * MINUTE) continue;
        if (++missing <= 200) list += L"    " + FmtTime(t) + L"\n";
    }
    c.status = missing ? 2 : 0;
    c.result = missing ? Fmt(L"%d of %d", missing, total) : L"No";
    c.detail = Fmt(L"PowerShell makes a small test file (__PSScriptPolicyTest) when it starts. The change journal\nshows %d of these starts", total);
    c.detail += missing ? L". The event log has nothing at these times:\n" + list + L"\nThe log was cleared or did not record. PowerShell 7 can also start without a log entry.\n" : L", and all of them are in the event log.\n";
    c.detail += Reach(j);
    return c;
}
static Check ServiceCheck() {
    Check c; c.name = L"Event log service"; c.status = 2; c.result = L"Could not check";
    DWORD start = 0, state = 0;
    bool known = RegDword(L"SYSTEM\\CurrentControlSet\\Services\\EventLog", L"Start", start);
    if (SC_HANDLE m = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)) {
        if (SC_HANDLE s = OpenServiceW(m, L"EventLog", SERVICE_QUERY_STATUS)) {
            SERVICE_STATUS st{}; if (QueryServiceStatus(s, &st)) state = st.dwCurrentState;
            CloseServiceHandle(s);
        }
        CloseServiceHandle(m);
    }
    bool off = known && start == SERVICE_DISABLED, running = state == SERVICE_RUNNING;
    if (off || state) { c.status = running && !off ? 0 : 1; c.result = off ? L"Disabled" : running ? L"Running" : L"Not running"; }
    c.detail = std::wstring(L"Windows Event Log service: ") + (off ? L"disabled" : L"enabled") + (running ? L", running" : L", not running");
    if (c.status == 1) c.detail += L"\n\nWithout this service Windows writes no event logs.";
    return c;
}
static Check PolicyCheck() {
    Check c; c.name = L"Turned off by policy";
    for (const wchar_t* base : { L"SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\", L"SOFTWARE\\Policies\\Microsoft\\PowerShellCore\\" })
        for (auto& k : { std::make_pair(L"ScriptBlockLogging", L"EnableScriptBlockLogging"), std::make_pair(L"ModuleLogging", L"EnableModuleLogging"), std::make_pair(L"Transcription", L"EnableTranscripting") }) {
            DWORD v;
            if (!RegDword(std::wstring(base) + k.first, k.second, v)) continue;
            c.detail += L"HKLM\\" + std::wstring(base) + k.first + L"\n    " + k.second + (v ? L" = on\n" : L" = off\n");
            if (!v && std::wstring(k.first) == L"ScriptBlockLogging") c.status = 2;
        }
    c.result = c.status ? L"Yes" : L"No";
    if (c.status) c.detail += std::wstring(L"\nWith script block logging set to off, Windows does not even log suspicious scripts.") + TWEAK_NOTE;
    else if (c.detail.empty()) c.detail = L"No policy is set. Windows then only logs scripts that it finds suspicious itself.";
    return c;
}
static Check ListCheck(const wchar_t* name, const std::vector<std::wstring>& v, const wchar_t* none) {
    Check c; c.name = name; c.status = v.empty() ? 0 : 1;
    c.result = v.empty() ? L"No" : Fmt(L"%zu found", v.size());
    for (size_t i = 0; i < v.size() && i < 200; i++) c.detail += v[i] + L"\n";
    if (v.empty()) c.detail = none;
    return c;
}

static std::vector<Check> RunChecks(const RecordFacts& f) {
    ULONGLONG installed = WindowsInstallTime();
    Journal j = ReadJournal();
    LogState op = StateOf(LOG_OP), classic = StateOf(LOG_CLASSIC);
    return { HistoryDeletedCheck(j), HistoryFileCheck(), ClearedCheck(), LogDeletedCheck(j), LogOffCheck(op, classic), LogStartCheck(op, classic, installed),
             MissingStartsCheck(j, f, classic), ServiceCheck(), PolicyCheck(),
             ListCheck(L"Commands that remove traces", f.cleaning, L"No command in the list removes traces."),
             ListCheck(L"PowerShell 2.0 used", f.oldEngine, L"PowerShell 2.0 does not log scripts. No start with it was found.") };
}
