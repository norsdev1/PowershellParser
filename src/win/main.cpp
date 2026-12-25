// PowerShellParser v1.0.0 - made by Nors
// Shows the PowerShell commands and scripts Windows kept, decodes hidden ones and marks suspicious ones. It never runs any of them.

#include "win.hpp"
#include "common.h"
#include "checks.h"

using ps::Source;

// ============================================================ data
struct Row { ps::Record r; std::wstring user, command, finding, hay; bool checked = false, gone = false; };
static HWND g_hwnd;
#define WM_APP_LOADED (WM_APP + 1)

static std::recursive_mutex g_m;    // guards the rows and messages: the window holds it while it handles a message
static std::vector<Row> g_rows;
static std::vector<uint64_t> g_logTimes;
static std::wstring g_warning, g_error;
static std::atomic<bool> g_loading{ false };
static std::atomic<int> g_done{ 0 }, g_total{ 0 };
static bool g_live = true;          // reading this PC, not copied files
static std::wstring g_source;       // file or folder that was opened, empty for this PC

static int g_sel = -1;              // index into g_rows
static std::vector<int> g_view;     // filtered + sorted indexes
static std::wstring g_search;
// filter pills. The first ones must all match; of the sources (F_HISTORY ...) one is enough.
enum { F_SUSPICIOUS, F_CLEANING, F_GONE, F_LOGON, F_HISTORY, F_SCRIPT, F_COMMAND, F_START, F_COUNT };
static ULONGLONG g_logon = 0;       // last interactive logon (UTC filetime)
static bool g_fOn[F_COUNT];
enum { COL_TIME, COL_SOURCE, COL_CMD, COL_COUNT };
static const wchar_t* COL_NAMES[COL_COUNT] = { L"Time", L"Source", L"Command" };
static float g_colW[COL_COUNT] = { 132, 84, 0 };     // at 100% scale; Command gets what is left over
static int g_sortCol = COL_TIME; static bool g_sortAsc = false;
static float g_split = 0.86f;       // list/details height
static bool g_details = true;       // details panel; X or Esc closes it, a double-click or the right-click menu opens it
static bool g_reveal = false;       // scroll the selected row into view on the next paint
static RECT g_splitRectY{};         // splitter area, for the resize cursor
static RECT g_colEdge[COL_COUNT - 1]{};   // header edges to drag, for the resize cursor
static std::wstring g_flash; static DWORD g_flashTick = 0;

// last interactive logon of a real user; boot time if none is found
static ULONGLONG LastLogon() {
    FILETIME now; GetSystemTimeAsFileTime(&now);
    ULONGLONG boot = FtToU(now) - GetTickCount64() * 10000ULL, best = 0;
    ULONG n = 0; PLUID ls = nullptr;
    if (LsaEnumerateLogonSessions(&n, &ls) != 0) return boot;
    for (ULONG i = 0; i < n; i++) {
        PSECURITY_LOGON_SESSION_DATA d = nullptr;
        if (LsaGetLogonSessionData(&ls[i], &d) != 0 || !d) continue;
        std::wstring dom(d->LogonDomain.Buffer ? d->LogonDomain.Buffer : L"", d->LogonDomain.Length / 2);
        bool human = d->LogonType == Interactive || d->LogonType == RemoteInteractive || d->LogonType == CachedInteractive;
        if (human && dom != L"Window Manager" && dom != L"Font Driver Host") best = std::max(best, (ULONGLONG)d->LogonTime.QuadPart);
        LsaFreeReturnBuffer(d);
    }
    LsaFreeReturnBuffer(ls);
    return best ? best : boot;
}
static void Flash(const std::wstring& s) { g_flash = s; g_flashTick = GetTickCount(); }
static void CopyText(const std::wstring& s) {
    if (!OpenClipboard(g_hwnd)) return;
    EmptyClipboard();
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, (s.size() + 1) * 2);
    if (h) { memcpy(GlobalLock(h), s.c_str(), (s.size() + 1) * 2); GlobalUnlock(h); SetClipboardData(CF_UNICODETEXT, h); }
    CloseClipboard();
    Flash(L"Copied to clipboard");
}
static void OpenInExplorer(const std::wstring& path) {
    std::wstring p = path;
    if (p.empty()) return;
    if (GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES) {
        std::wstring args = L"/select,\"" + p + L"\"";
        ShellExecuteW(g_hwnd, L"open", L"explorer.exe", args.c_str(), nullptr, SW_SHOWNORMAL);
    } else {
        std::wstring d = DirOf(p);
        auto isDir = [](const std::wstring& x) { DWORD a = GetFileAttributesW(x.c_str()); return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY); };
        while (!d.empty() && !isDir(d)) d = DirOf(d);   // only ever open a folder, never a file
        if (d.empty()) { Flash(L"Folder does not exist"); return; }
        ShellExecuteW(g_hwnd, L"open", d.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        Flash(L"File is gone, opened the nearest existing folder");
    }
}

static const wchar_t* SourceName(Source s) {
    static const wchar_t* n[] = { L"History", L"Script block", L"Command", L"Start", L"Transcript", L"Script file" };
    return n[(int)s];
}
static Row MakeRow(ps::Record&& rec) {
    Row w;
    try { ps::analyse(rec); } catch (...) { rec.layers.clear(); }
    w.user = widen(rec.user);
    std::string one = rec.text.substr(0, 600);
    if (one.size() < rec.text.size()) {                    // not half a letter at the end
        while (!one.empty() && ((unsigned char)one.back() & 0xC0) == 0x80) one.pop_back();
        if (!one.empty() && (unsigned char)one.back() >= 0xC0) one.pop_back();
    }
    bool gap = false;
    for (wchar_t c : widen(one)) { if (c <= 32) gap = !w.command.empty(); else { if (gap) w.command += L' '; gap = false; w.command += c; } }
    for (auto& f : rec.findings) w.finding += (w.finding.empty() ? L"" : L", ") + widen(f.text);
    w.hay = widen(rec.text) + L"\n" + widen(rec.user + "\n" + rec.script + "\n" + rec.origin + "\n" + rec.host + "\n") + w.finding + L"\n" + SourceName(rec.source);
    for (auto& l : rec.layers) w.hay += L"\n" + widen(l.text);
    w.hay = Lower(w.hay);
    if (g_live && rec.script.size() > 3 && rec.script[1] == ':' && rec.source != Source::File) {
        w.checked = true;
        DWORD a = GetFileAttributesW(widen(rec.script).c_str()), e = GetLastError();
        w.gone = a == INVALID_FILE_ATTRIBUTES && (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND);
    }
    w.r = std::move(rec);
    return w;
}
static void LoadAndCheck() {
    Loaded d; std::vector<Row> rows;
    try {
        d = g_live ? loadPC() : loadPath(g_source);
        g_total = (int)d.records.size();
        rows.resize(d.records.size());
        std::atomic<size_t> next{ 0 };
        auto work = [&] { for (size_t i; (i = next++) < rows.size(); g_done++) rows[i] = MakeRow(std::move(d.records[i])); };
        std::vector<std::thread> pool;
        for (unsigned i = 0, n = std::max(2u, std::min(6u, std::thread::hardware_concurrency())); i < n; i++) pool.emplace_back(work);
        for (auto& t : pool) t.join();
    } catch (...) { d.error = L"The records could not be read"; rows.clear(); }
    std::lock_guard<std::recursive_mutex> l(g_m);
    g_rows = std::move(rows); g_logTimes = std::move(d.logTimes);
    g_error = d.error; g_warning.clear();
    for (size_t i = 0; i < d.notes.size() && i < 3; i++) g_warning += (i ? L"   |   " : L"") + d.notes[i];
    if (d.notes.size() > 3) g_warning += Fmt(L"   |   and %zu more", d.notes.size() - 3);
    g_sel = -1; g_view.clear();
    g_loading = false;
    PostMessageW(g_hwnd, WM_APP_LOADED, 0, 0);
}
static void StartLoad() {
    if (g_loading) return;
    g_loading = true; g_done = 0; g_total = 0;
    g_logon = LastLogon();
    std::thread(LoadAndCheck).detach();
}

// ---------- derived data
static Col LevelColor(int l) { return l == ps::HIGH ? C_RED : l == ps::MEDIUM ? C_AMBER : C_DIM; }
static std::wstring CellText(const Row& r, int col) {
    switch (col) {
        case COL_TIME: return FmtTime(r.r.time);
        case COL_SOURCE: return SourceName(r.r.source);
        case COL_CMD: return r.command;
    }
    return L"";
}
static bool PassFilter(const Row& r, int f) {
    switch (f) {
        case F_SUSPICIOUS: return r.r.level() >= ps::MEDIUM;
        case F_CLEANING: for (auto& x : r.r.findings) if (x.cleaning) return true; return false;
        case F_GONE: return r.gone;
        case F_LOGON: return r.r.time >= g_logon;
    }
    return f >= F_HISTORY && f <= F_START && (int)r.r.source == f - F_HISTORY;
}
static bool SourceShown(const Row& r) {
    bool any = false;
    for (int f = F_HISTORY; f <= F_START; f++) { if (g_fOn[f] && PassFilter(r, f)) return true; any = any || g_fOn[f]; }
    return !any;
}
static bool g_dirty = true;         // rows, filters, search or order changed since the last BuildView
static void BuildView() {
    static std::wstring lastQ; static bool lastF[F_COUNT]; static int lastCol = -1; static bool lastAsc;
    if (!g_dirty && lastQ == g_search && !memcmp(lastF, g_fOn, sizeof(lastF)) && lastCol == g_sortCol && lastAsc == g_sortAsc) return;
    g_dirty = false; lastQ = g_search; memcpy(lastF, g_fOn, sizeof(lastF)); lastCol = g_sortCol; lastAsc = g_sortAsc;
    g_view.clear();
    std::wstring q = Lower(g_search);
    for (int i = 0; i < (int)g_rows.size(); i++) {
        const Row& r = g_rows[i];
        bool pass = SourceShown(r);
        for (int f = 0; f < F_HISTORY && pass; f++) pass = !g_fOn[f] || PassFilter(r, f);
        if (pass && (q.empty() || r.hay.find(q) != std::wstring::npos)) g_view.push_back(i);
    }
    std::vector<std::wstring> keys(g_rows.size());
    if (g_sortCol != COL_TIME) for (int i : g_view) keys[i] = Lower(CellText(g_rows[i], g_sortCol));
    std::stable_sort(g_view.begin(), g_view.end(), [&](int a, int b) {
        const ps::Record &x = g_rows[a].r, &y = g_rows[b].r;
        int c = g_sortCol == COL_TIME ? 0 : keys[a].compare(keys[b]);
        if (c) return g_sortAsc ? c < 0 : c > 0;
        bool up = g_sortCol == COL_TIME && g_sortAsc;      // equal rows: newest first; history without a time: last line first
        if (x.time != y.time) return up ? x.time < y.time : x.time > y.time;
        if (x.origin != y.origin) return x.origin < y.origin;
        return up ? x.order < y.order : x.order > y.order;
    });
}
struct KV { std::wstring k, v; Col c; };
static std::vector<std::wstring> Links(const ps::Record& r) {
    std::vector<std::wstring> out;
    auto scan = [&](const std::string& t) {
        std::string l = ps::lower(t);
        for (size_t p = 0; (p = l.find("http", p)) != std::string::npos && out.size() < 20; p++) {
            size_t s = l.compare(p, 7, "http://") == 0 ? 7 : l.compare(p, 8, "https://") == 0 ? 8 : 0;
            if (!s) continue;
            size_t e = t.find_first_of(" \t\r\n'\"`<>|;(){},", p + s);
            std::wstring u = widen(t.substr(p, e == std::string::npos ? e : e - p));
            if (u.size() > s && std::find(out.begin(), out.end(), u) == out.end()) out.push_back(u);
        }
    };
    scan(r.text); for (auto& x : r.layers) scan(x.text);
    return out;
}
static std::vector<KV> DetailRows(const Row& w) {
    const ps::Record& r = w.r;
    std::vector<KV> d;
    for (auto& f : r.findings) d.push_back({ L"Finding", widen(f.text), LevelColor(f.level) });
    for (auto& u : Links(r)) d.push_back({ L"Link", u, C_AMBER });
    auto add = [&](const wchar_t* k, const std::wstring& v, Col c = C_TEXT) { if (!v.empty()) d.push_back({ k, v, c }); };
    add(L"Source", SourceName(r.source));
    bool script = r.source == Source::File;
    if (r.time) add(script ? L"File last changed" : r.source == Source::History ? L"History last written" : r.runs > 1 ? L"Last run" : L"Time", FmtTime(r.time));
    else if (r.before) add(L"Time", L"Not recorded, before " + FmtTime(r.before), C_DIM);
    if (r.runs > 1) { add(L"First run", FmtTime(r.first)); add(L"Runs", std::to_wstring(r.runs)); }
    if (r.logged) add(L"Same text in event log", FmtTime(r.logged));
    if (r.ended) add(L"Closed", FmtTime(r.ended));
    add(L"User", w.user);
    add(L"Script path", widen(r.script));
    if (w.checked) add(L"Script status", w.gone ? L"Not on disk" : L"On disk", w.gone ? C_RED : C_GREEN);
    if (r.source != Source::Start) add(L"Started with", widen(r.host));
    add(L"PowerShell version", widen(r.engine));
    add(L"Process ID", widen(r.pid));
    if (r.parts > 1) add(L"Parts", Fmt(L"%d of %d found", r.partsFound, r.parts), r.partsFound < r.parts ? C_AMBER : C_TEXT);
    add(L"Script block ID", widen(r.blockId));
    if (!script) add(L"Read from", widen(r.origin));
    if (r.line) add(L"Line", std::to_wstring(r.line));
    return d;
}
static std::wstring Crlf(const std::wstring& s) { std::wstring o; for (wchar_t c : s) if (c == L'\n') o += L"\r\n"; else if (c != L'\r') o += c; return o; }
static std::wstring DecodedText(const Row& w) {
    std::wstring s;
    for (auto& l : w.r.layers) s += (s.empty() ? L"" : L"\r\n\r\n") + (L"# " + widen(l.kind) + L":\r\n") + Crlf(widen(l.text));
    return s;
}
static std::wstring Summary(const Row& w) {
    std::wstring s;
    for (auto& f : DetailRows(w)) s += Fmt(L"%-24ls: ", f.k.c_str()) + f.v + L"\r\n";
    s += L"\r\n" + Crlf(widen(w.r.text)) + L"\r\n";
    if (w.r.encoded()) s += L"\r\n" + DecodedText(w) + L"\r\n";
    return s;
}

// ============================================================ drawing (Direct2D + DirectWrite, pixel coordinates)
static ID2D1Factory* g_d2d;
static IDWriteFactory* g_dw;
static IWICImagingFactory* g_wic;
static ID2D1HwndRenderTarget* g_rt;
static ID2D1SolidColorBrush* g_br;
static ID2D1Bitmap* g_logo;
static float g_scale = 1.0f;
static int S(float v) { return (int)(v * g_scale + 0.5f); }
static IDWriteTextFormat *fUI, *fBold, *fSmall, *fTitle, *fIcon, *fCode, *fRow;
static float g_charW = 7;           // width of one letter of fCode
template <class T> static void Rel(T*& p) { if (p) { p->Release(); p = nullptr; } }

static IDWriteTextFormat* MakeFormat(const wchar_t* family, DWRITE_FONT_WEIGHT weight, float size) {
    IDWriteTextFormat* f = nullptr;
    if (FAILED(g_dw->CreateTextFormat(family, nullptr, weight, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, size * g_scale, L"en-us", &f)) || !f) return nullptr;
    f->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
    f->SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
    IDWriteInlineObject* dots = nullptr;   // text that does not fit ends with "..."
    g_dw->CreateEllipsisTrimmingSign(f, &dots);
    DWRITE_TRIMMING tr{ DWRITE_TRIMMING_GRANULARITY_CHARACTER, 0, 0 };
    f->SetTrimming(&tr, dots);
    if (dots) dots->Release();
    return f;
}
static int TextW(const std::wstring& s, IDWriteTextFormat* f);
static void MakeFonts() {
    for (auto* f : { &fUI, &fBold, &fSmall, &fTitle, &fIcon, &fCode, &fRow }) Rel(*f);
    fUI = MakeFormat(L"Segoe UI", DWRITE_FONT_WEIGHT_NORMAL, 13.5f);
    fBold = MakeFormat(L"Segoe UI", DWRITE_FONT_WEIGHT_SEMI_BOLD, 13.5f);
    fSmall = MakeFormat(L"Segoe UI", DWRITE_FONT_WEIGHT_NORMAL, 12.5f);
    fTitle = MakeFormat(L"Segoe UI", DWRITE_FONT_WEIGHT_SEMI_BOLD, 15);
    fIcon = MakeFormat(L"Segoe MDL2 Assets", DWRITE_FONT_WEIGHT_NORMAL, 12);
    fCode = MakeFormat(L"Consolas", DWRITE_FONT_WEIGHT_NORMAL, 13);
    fRow = MakeFormat(L"Consolas", DWRITE_FONT_WEIGHT_NORMAL, 12);
    if (int w = TextW(std::wstring(100, L'0'), fCode)) g_charW = w / 100.0f;
}
static D2D1_RECT_F RF(const RECT& r) { return { (float)r.left, (float)r.top, (float)r.right, (float)r.bottom }; }
static RECT R(int l, int t, int r, int b) { RECT x = { l, t, r, b }; return x; }
static void Fill(const RECT& r, Col c) { g_br->SetColor(c); g_rt->FillRectangle(RF(r), g_br); }
static void FillRound(const RECT& r, float rad, Col c) { g_br->SetColor(c); g_rt->FillRoundedRectangle({ RF(r), rad * g_scale, rad * g_scale }, g_br); }
static void StrokeRound(const RECT& r, float rad, Col c) {
    g_br->SetColor(c);
    D2D1_RECT_F f = RF(r); f.left += .5f; f.top += .5f; f.right -= .5f; f.bottom -= .5f;
    g_rt->DrawRoundedRectangle({ f, rad * g_scale, rad * g_scale }, g_br, 1);
}
static void Text(RECT r, const std::wstring& s, Col c, IDWriteTextFormat* f, UINT fmt = DT_LEFT) {
    if (!f || s.empty() || r.right <= r.left) return;
    if (fmt & DT_CENTER) f->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_CENTER);
    else if (fmt & DT_RIGHT) f->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_TRAILING);
    g_br->SetColor(c);
    g_rt->DrawText(s.c_str(), (UINT32)s.size(), f, RF(r), g_br, D2D1_DRAW_TEXT_OPTIONS_CLIP);
    f->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_LEADING);
}
static int TextW(const std::wstring& s, IDWriteTextFormat* f) {
    IDWriteTextLayout* l = nullptr;
    float w = 0;
    if (f && SUCCEEDED(g_dw->CreateTextLayout(s.c_str(), (UINT32)s.size(), f, 10000, 100, &l))) {
        DWRITE_TEXT_METRICS m;
        if (SUCCEEDED(l->GetMetrics(&m))) w = m.widthIncludingTrailingWhitespace;
        l->Release();
    }
    return (int)(w + 0.99f);
}
static void PushClip(const RECT& r) { g_rt->PushAxisAlignedClip(RF(r), D2D1_ANTIALIAS_MODE_ALIASED); }
static void PopClip() { g_rt->PopAxisAlignedClip(); }

static ID2D1Bitmap* IconBitmap(HICON h) {
    if (!h || !g_rt || !g_wic) return nullptr;
    IWICBitmap* wb = nullptr; IWICFormatConverter* cv = nullptr; ID2D1Bitmap* bmp = nullptr;
    if (SUCCEEDED(g_wic->CreateBitmapFromHICON(h, &wb)) && SUCCEEDED(g_wic->CreateFormatConverter(&cv)) &&
        SUCCEEDED(cv->Initialize(wb, GUID_WICPixelFormat32bppPBGRA, WICBitmapDitherTypeNone, nullptr, 0, WICBitmapPaletteTypeMedianCut)))
        g_rt->CreateBitmapFromWicBitmap(cv, nullptr, &bmp);
    Rel(cv); Rel(wb);
    return bmp;
}
static void DropTarget() { Rel(g_logo); Rel(g_br); Rel(g_rt); }
static bool EnsureTarget() {
    if (g_rt) return true;
    RECT rc; GetClientRect(g_hwnd, &rc);
    auto props = D2D1::RenderTargetProperties(D2D1_RENDER_TARGET_TYPE_DEFAULT, D2D1::PixelFormat(), 96, 96);   // 96 = draw in pixels
    if (FAILED(g_d2d->CreateHwndRenderTarget(props, D2D1::HwndRenderTargetProperties(g_hwnd, D2D1::SizeU(rc.right, rc.bottom)), &g_rt))) return false;
    g_rt->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_CLEARTYPE);
    g_rt->CreateSolidColorBrush(C_TEXT, &g_br);
    HICON li = (HICON)LoadImageW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(1), IMAGE_ICON, 64, 64, LR_DEFAULTCOLOR);
    g_logo = IconBitmap(li);
    if (li) DestroyIcon(li);
    return g_br != nullptr;
}

// ---------- deferred actions: shell windows never open inside Paint
enum { A_OPEN = 2, A_URL, A_DETAILS, A_REFRESH, A_CHECKS, A_THISPC };   // 1 is "copy" in the menu
#define WM_APP_ACTION (WM_APP + 3)
static std::vector<std::pair<int, std::wstring>> g_actions;
static void Defer(int a, const std::wstring& arg = L"") { g_actions.push_back({ a, arg }); PostMessageW(g_hwnd, WM_APP_ACTION, 0, 0); }
static void OpenChecks();
static void RunActions() {
    std::vector<std::pair<int, std::wstring>> list;
    list.swap(g_actions);
    for (auto& a : list) {
        if (a.first == A_OPEN) OpenInExplorer(a.second);
        else if (a.first == A_URL) ShellExecuteW(nullptr, L"open", a.second.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        else if (a.first == A_DETAILS) { g_details = !g_details; g_reveal = true; }
        else if (a.first == A_REFRESH) StartLoad();
        else if (a.first == A_CHECKS) OpenChecks();
        else if (a.first == A_THISPC && !g_loading) { g_live = true; g_source.clear(); StartLoad(); }
    }
    InvalidateRect(g_hwnd, nullptr, FALSE);
}

// ---------- immediate mode input
struct Input { int mx = -1, my = -1, px = -1, py = -1; bool down = false, pressed = false, released = false, dbl = false; int wheel = 0; } in;
static bool g_swallow = false;           // a press that closed the menu must not click what is under it
static int g_focus = 0;                  // focused text box id
static std::wstring* g_focusBuf = nullptr;
static bool g_focusClaimed = false;
static int g_dragId = 0, g_dragStart = 0, g_dragScroll = 0;
enum { ID_SEARCH = 1, DRAG_SPLIT = 10, DRAG_SB_LIST, DRAG_SB_INFO, DRAG_SB_CODE, DRAG_SPLIT_X, DRAG_COL };   // DRAG_COL + n: right edge of column n
static int g_listScroll = 0, g_infoScroll = 0, g_codeScroll = 0;
static std::wstring g_tipText;

// right-click menu (drawn by us)
struct MenuItem { std::wstring label; int kind; std::wstring arg; bool enabled; };   // kind: 0 separator, 1 copy, else the action to run
static bool g_menuOpen = false;
static RECT g_menuRect{};
static std::vector<MenuItem> g_menuItems;

static bool Pt(const RECT& r, int x, int y) { return x >= r.left && x < r.right && y >= r.top && y < r.bottom; }
static bool Hover(const RECT& r) { return g_dragId == 0 && !g_menuOpen && Pt(r, in.mx, in.my); }
static bool Click(const RECT& r) {
    if (in.released && Pt(r, in.mx, in.my) && Pt(r, in.px, in.py)) { in.released = false; return true; }
    return false;
}
// filled blue button (main action)
static bool PrimaryButton(const RECT& r, const std::wstring& label, bool busy) {
    bool hv = Hover(r), pr = hv && in.down;
    Col c = busy ? Alpha(C_ACCENT, 0.5f) : pr ? Rgb(0.22f, 0.43f, 0.92f) : hv ? Rgb(0.38f, 0.58f, 1.0f) : C_ACCENT;
    FillRound(r, 5, c);
    Text(r, label, Rgb(1, 1, 1, busy ? 0.7f : 1), fUI, DT_CENTER);
    return Click(r) && !busy;
}
static bool Button(const RECT& r, const std::wstring& label) {
    bool hv = Hover(r), pr = hv && in.down;
    FillRound(r, 5, pr ? C_LINE : hv ? C_HOVER : C_PANEL);
    StrokeRound(r, 5, hv ? C_ACCENT : C_LINE);
    Text(r, label, hv ? C_TEXT : C_DIM, fUI, DT_CENTER);
    return Click(r);
}
static void TextBox(int id, const RECT& r, std::wstring& buf, const wchar_t* hint) {
    bool pressedHere = in.pressed && Pt(r, in.px, in.py) && !g_menuOpen;
    if (pressedHere) { g_focus = id; g_focusClaimed = true; }
    bool focused = g_focus == id;
    if (focused) g_focusBuf = &buf;
    FillRound(r, 5, C_BG);
    StrokeRound(r, 5, focused ? C_ACCENT : C_LINE);
    RECT t = R(r.left + S(10), r.top, r.right - S(28), r.bottom);
    if (buf.empty() && !focused) Text(t, hint, C_DIM, fUI);
    else {
        std::wstring shown = buf + (focused ? L"|" : L"");
        Text(t, shown, C_TEXT, fUI, TextW(shown, fUI) > t.right - t.left ? DT_RIGHT : DT_LEFT);
    }
    if (!buf.empty()) {
        RECT x = R(r.right - S(26), r.top, r.right - S(4), r.bottom);
        Text(x, L"\xE711", Hover(x) ? C_TEXT : C_DIM, fIcon, DT_CENTER);
        if (Click(x)) buf.clear();
    }
}
static void Scrollbar(int dragId, const RECT& area, int contentH, int& scroll) {
    int viewH = area.bottom - area.top;
    int maxS = std::max(0, contentH - viewH);
    scroll = std::max(0, std::min(scroll, maxS));
    if (maxS <= 0 || viewH <= 0) return;
    RECT track = R(area.right - S(9), area.top + S(2), area.right - S(3), area.bottom - S(2));
    int trackH = std::max(1, (int)(track.bottom - track.top));
    int th = std::max(S(24), (int)((long long)trackH * viewH / contentH));
    int range = std::max(1, trackH - th);
    RECT hit = R(area.right - S(12), area.top, area.right, area.bottom);
    int ty = track.top + (int)((long long)range * scroll / maxS);
    RECT thumb = R(track.left, ty, track.right, ty + th);
    if (in.pressed && Pt(hit, in.px, in.py) && !g_menuOpen) {
        if (!Pt(thumb, in.px, in.py)) scroll = (int)((long long)(in.py - track.top - th / 2) * maxS / range);
        g_dragId = dragId; g_dragStart = in.py; g_dragScroll = std::max(0, std::min(scroll, maxS)); in.pressed = false;
    }
    if (g_dragId == dragId && in.down) scroll = g_dragScroll + (int)((long long)(in.my - g_dragStart) * maxS / range);
    scroll = std::max(0, std::min(scroll, maxS));
    ty = track.top + (int)((long long)range * scroll / maxS);
    thumb = R(track.left, ty, track.right, ty + th);
    Col c = g_dragId == dragId ? C_ACCENT : Pt(hit, in.mx, in.my) ? Rgb(0.26f, 0.29f, 0.36f) : Rgb(0.20f, 0.22f, 0.28f);
    FillRound(thumb, 3, c);
}
static void Wheel(const RECT& r, int& scroll, int step) {
    if (in.wheel && Pt(r, in.mx, in.my) && !g_menuOpen) { scroll -= in.wheel * step * 3 / WHEEL_DELTA; in.wheel = 0; }
}

// hit lists from the last paint, for right-click
static std::vector<std::pair<RECT, int>> g_rowHits;
static std::vector<std::pair<RECT, std::wstring>> g_copyHits;
static std::vector<std::pair<RECT, int>> g_codeHits;
static RECT g_listBody{};
static int g_rowH = 22;

// ---------- top bar: logo + title | search | ... | buttons, then the filters; returns its height
static const int kBarH = 44, kCtlH = 28, kPad = 12, kFooterH = 24;
static const wchar_t* PILL_NAMES[F_COUNT] = { L"Suspicious", L"Removes traces", L"Script not on disk", L"Since logon",
    L"History", L"Script blocks", L"Commands", L"Starts" };
static const wchar_t* PILL_TIPS[F_COUNT] = {
    L"Commands and scripts with a red or yellow finding.\nA finding is a reason to look closer, not proof.",
    L"Commands that delete history, logs or other records, or stop them from being written.",
    L"The script file that ran is no longer at its path: deleted, moved or renamed.",
    L"Since the user's last logon. History commands have no time, except the last one.",
    L"Commands typed in a PowerShell window (PSReadLine history file).\nThe file keeps the order but no times.",
    L"Scripts Windows wrote to the event log (event 4104).\nWithout extra logging Windows only does this for scripts it finds suspicious.",
    L"Single commands from the event log (events 4103 and 800).",
    L"How PowerShell was started, with the full command line (events 400, 403 and 600)." };
static int g_count[F_COUNT];
static void CountAll() { for (int f = 0; f < F_COUNT; f++) { g_count[f] = 0; for (auto& r : g_rows) g_count[f] += PassFilter(r, f); } }
static Col PillColor(int i) { return i == F_SUSPICIOUS || i == F_CLEANING || i == F_GONE ? C_RED : C_ACCENT; }

static int DrawTopBar(int w) {
    int bh = S(kBarH), ch = S(kCtlH), cy = (bh - ch) / 2;
    std::wstring labels[F_COUNT]; RECT pr[F_COUNT];
    int x = S(kPad), y = bh;
    for (int i = 0; i < F_COUNT; i++) {
        labels[i] = Fmt(L"%ls  %d", PILL_NAMES[i], g_count[i]);
        int pw = TextW(labels[i], fUI) + S(22);
        if (i == F_HISTORY) x += S(10);            // a gap between the groups
        if (x + pw > w - S(kPad)) { x = S(kPad); y += ch + S(6); }
        pr[i] = R(x, y, x + pw, y + ch); x += pw + S(6);
    }
    int full = y + ch + S(8);
    Fill(R(0, 0, w, full), C_PANEL);
    Fill(R(0, full, w, full + 1), C_LINE);
    x = S(kPad);
    if (g_logo) g_rt->DrawBitmap(g_logo, RF(R(x, (bh - S(22)) / 2, x + S(22), (bh - S(22)) / 2 + S(22))));
    Text(R(x + S(30), 0, x + S(300), bh), APP_NAME, C_TEXT, fTitle);
    int left = x + S(30) + TextW(APP_NAME, fTitle) + S(22), rx = w - S(kPad);
    std::wstring refresh = g_loading ? L"Reading..." : L"Refresh";
    int bw = TextW(refresh, fUI) + S(32);
    if (PrimaryButton(R(rx - bw, cy, rx, cy + ch), refresh, g_loading)) Defer(A_REFRESH);
    rx -= bw + S(8);
    const wchar_t* second = g_live ? L"PowerShell Bypass" : L"Back to this PC";
    bw = TextW(second, fUI) + S(28);
    if (Button(R(rx - bw, cy, rx, cy + ch), second) && !g_loading) Defer(g_live ? A_CHECKS : A_THISPC);
    rx -= bw + S(16);
    TextBox(ID_SEARCH, R(left, cy, std::min(left + S(620), rx), cy + ch), g_search, L"Search...");
    for (int i = 0; i < F_COUNT; i++) {
        const RECT& r = pr[i];
        if (Click(r)) { g_fOn[i] = !g_fOn[i]; g_listScroll = 0; }     // before drawing, so the click shows at once
        bool on = g_fOn[i], hv = Hover(r);
        Col pc = PillColor(i);
        FillRound(r, 14, on ? Alpha(pc, hv ? 0.30f : 0.22f) : hv ? C_HOVER : C_PANEL);
        StrokeRound(r, 14, on ? pc : C_LINE);
        Text(r, labels[i], on ? pc : C_TEXT, fUI, DT_CENTER);
        if (hv) g_tipText = PILL_TIPS[i];
    }
    return full;
}

// ---------- command table
static void ColumnXs(const RECT& r, int* xs) {
    int x = r.left + S(10);
    for (int i = 0; i < COL_COUNT; i++) { xs[i] = x; x += S(g_colW[i]); }
    xs[COL_COUNT] = r.right - S(12);
}
static void DrawTable(const RECT& r) {
    FillRound(r, 6, C_PANEL);
    int xs[COL_COUNT + 1];
    ColumnXs(r, xs);
    RECT hdr = R(r.left + 1, r.top + 1, r.right - 1, r.top + S(26));
    static int grab = 0;                     // distance from the mouse to the edge it holds
    for (int i = 0; i < COL_COUNT - 1; i++) {
        if (in.pressed && !g_menuOpen && Pt(g_colEdge[i], in.px, in.py)) { g_dragId = DRAG_COL + i; grab = xs[i + 1] - in.px; in.pressed = in.released = false; }
        if (g_dragId != DRAG_COL + i || !in.down) continue;
        int want = in.mx + grab - xs[i], spare = xs[COL_COUNT] - xs[COL_CMD] - S(200);      // Command keeps some room
        g_colW[i] = std::max(S(40), std::min(xs[i + 1] - xs[i] + std::max(0, spare), want)) / g_scale;
        ColumnXs(r, xs);
    }
    for (int i = 0; i < COL_COUNT; i++) {
        RECT c = R(xs[i] - S(4), hdr.top, xs[i + 1], hdr.bottom);
        bool hv = Hover(c);
        std::wstring label = COL_NAMES[i];
        if (g_sortCol == i) label += g_sortAsc ? L"  \x25B2" : L"  \x25BC";
        Text(R(xs[i], hdr.top, xs[i + 1] - S(10), hdr.bottom), label, hv || g_sortCol == i ? C_TEXT : C_DIM, fBold);
        if (hv && i == COL_TIME) g_tipText = L"Last time the command ran. History files keep no times: only the last command has one,\nand the others stand below in the order they were typed. For script files: last change.";
        if (Click(c)) { if (g_sortCol == i) g_sortAsc = !g_sortAsc; else { g_sortCol = i; g_sortAsc = i != COL_TIME; } }
    }
    for (int i = 0; i < COL_COUNT - 1; i++) {
        int e = xs[i + 1] - S(6);
        g_colEdge[i] = R(e - S(5), hdr.top, e + S(6), hdr.bottom);
        bool hot = g_dragId == DRAG_COL + i || Hover(g_colEdge[i]);
        Fill(R(e, hdr.top + S(hot ? 2 : 6), e + 1, hdr.bottom - S(hot ? 2 : 6)), hot ? C_ACCENT : C_LINE);
    }
    Fill(R(r.left + 1, hdr.bottom, r.right - 1, hdr.bottom + 1), C_LINE);
    RECT body = R(r.left + 1, hdr.bottom + 1, r.right - 1, r.bottom - S(4));
    g_listBody = body;
    int rowH = S(18); g_rowH = rowH;
    Wheel(body, g_listScroll, rowH);
    int contentH = (int)g_view.size() * rowH;
    if (g_reveal) {
        g_reveal = false;
        int pos = (int)(std::find(g_view.begin(), g_view.end(), g_sel) - g_view.begin()), viewH = body.bottom - body.top;
        if (pos < (int)g_view.size()) g_listScroll = std::min(pos * rowH, std::max(g_listScroll, (pos + 1) * rowH - viewH));
    }
    g_listScroll = std::max(0, std::min(g_listScroll, contentH - (int)(body.bottom - body.top)));
    g_rowHits.clear();
    PushClip(body);
    if (g_view.empty())
        Text(body, g_loading ? L"Reading PowerShell records..." : !g_error.empty() ? g_error : g_rows.empty() ? L"No PowerShell records were found." : L"No commands match the current filters.", g_error.empty() || g_loading ? C_DIM : C_RED, fUI, DT_CENTER);
    for (int n = g_listScroll / rowH; n < (int)g_view.size(); n++) {
        int y = body.top + n * rowH - g_listScroll;
        if (y > body.bottom) break;
        int idx = g_view[n];
        const Row& f = g_rows[idx];
        RECT row = R(body.left, y, body.right - S(12), y + rowH);
        bool sel = idx == g_sel, hv = Hover(row) && Pt(body, in.mx, in.my);
        if (sel) Fill(row, C_ROW_SEL); else if (hv) Fill(row, Rgb(1, 1, 1, 0.055f)); else if (n & 1) Fill(row, Rgb(1, 1, 1, 0.018f));
        if (in.pressed && Pt(row, in.px, in.py) && Pt(body, in.px, in.py) && !g_menuOpen) {
            if (g_sel != idx) { g_sel = idx; g_infoScroll = g_codeScroll = 0; }
            in.pressed = false;
        }
        if (in.dbl && Pt(row, in.mx, in.my) && Pt(body, in.mx, in.my)) { in.dbl = false; if (!g_details) Defer(A_DETAILS); }
        g_rowHits.push_back({ row, idx });
        for (int i = 0; i < COL_COUNT; i++) {
            Col col = i != COL_CMD ? C_DIM : f.r.level() >= ps::MEDIUM ? LevelColor(f.r.level()) : C_TEXT;
            Text(R(xs[i], y, xs[i + 1] - S(8), y + rowH), CellText(f, i), col, i == COL_CMD ? fRow : fSmall);
        }
    }
    PopClip();
    Scrollbar(DRAG_SB_LIST, body, contentH, g_listScroll);
}

// ---------- details: the command with its decoded layers on the left, its values on the right
struct CodeRun { int at; std::wstring text; Col c; };
static std::vector<std::vector<CodeRun>> g_code;     // screen lines of the selected command
static std::vector<int> g_codeLine;                  // the real line each screen line belongs to
static float g_splitX = 0.62f;
static RECT g_splitRectX{};

static bool Keyword(const std::string& w) {
    static const std::set<std::string> k = { "if", "else", "elseif", "for", "foreach", "while", "do", "until", "switch", "function", "filter", "param", "return", "break", "continue", "try", "catch", "finally",
        "throw", "trap", "in", "begin", "process", "end", "class", "enum", "using", "exit", "data", "dynamicparam", "hidden", "static" };
    return k.count(w) != 0;
}
static void AddCode(const std::string& text, int cols, int& line) {
    static const Col CMD = Rgb(0.50f, 0.68f, 1.0f), VAR = Rgb(0.45f, 0.85f, 0.70f), STR = Rgb(0.93f, 0.72f, 0.45f), KEY = Rgb(0.78f, 0.58f, 0.96f), TYPE = Rgb(0.42f, 0.80f, 0.90f);
    const size_t LIMIT = 1u << 20;
    std::vector<CodeRun> cur; int col = 0; bool head = true;      // head: the next word is a command
    auto wrap = [&] { g_code.push_back(std::move(cur)); g_codeLine.push_back(line); cur.clear(); col = 0; };
    auto put = [&](const std::string& s, Col c) {
        std::wstring part;
        auto flush = [&] { if (!part.empty()) { cur.push_back({ col - (int)part.size(), part, c }); part.clear(); } };
        for (wchar_t ch : widen(s)) {
            if (ch == L'\r') continue;
            if (ch == L'\n') { flush(); wrap(); line++; continue; }
            int n = ch == L'\t' ? 4 - col % 4 : 1;
            for (int i = 0; i < n; i++) {
                if (col >= cols) { flush(); wrap(); }
                part += ch == L'\t' ? L' ' : ch < 32 || ch == 0x200B || (ch >= 0x202A && ch <= 0x202E) ? L'\x00B7' : ch;     // show characters that would hide text
                col++;
            }
        }
        flush();
    };
    bool cut = text.size() > LIMIT;
    std::string shown = text.substr(0, LIMIT);
    while (cut && !shown.empty() && ((unsigned char)shown.back() & 0x80)) shown.pop_back();
    for (auto& t : ps::lex(shown)) {
        Col c = C_TEXT; bool next = false;
        switch (t.kind) {
            case ps::Tok::Space: put(t.raw, c); if (t.raw.find('\n') != std::string::npos) head = true; continue;
            case ps::Tok::Comment: put(t.raw, C_DIM); continue;
            case ps::Tok::Word: { bool key = Keyword(ps::lower(t.value)); c = key ? KEY : head ? CMD : C_TEXT; break; }
            case ps::Tok::Param: c = C_DIM; break;
            case ps::Tok::Variable: c = VAR; break;
            case ps::Tok::String: c = STR; break;
            case ps::Tok::Number: c = STR; break;
            case ps::Tok::Type: c = TYPE; break;
            case ps::Tok::Op: next = t.raw.find_first_of("|;{(=&") != std::string::npos; break;
        }
        put(t.raw, c); head = next;
    }
    if (cut) { wrap(); line++; put("[The text is too long to show in full. Copy command gives all of it.]", C_AMBER); }
    wrap(); line++;
}
static void BuildCode(int cols) {
    static int lastSel = -1, lastCols = 0; static const Row* lastRow = nullptr; static std::string lastText;
    const Row& w = g_rows[g_sel];
    if (lastSel == g_sel && lastCols == cols && lastRow == &w && lastText == w.r.text) return;
    lastSel = g_sel; lastCols = cols; lastRow = &w; lastText = w.r.text;
    g_code.clear(); g_codeLine.clear();
    int line = 0;
    AddCode(w.r.text, cols, line);
    for (auto& l : w.r.layers) {
        g_code.push_back({}); g_codeLine.push_back(line++);
        g_code.push_back({ { 0, L"DECODED: " + widen(l.kind), C_ACCENT } }); g_codeLine.push_back(line++);
        AddCode(l.text, cols, line);
    }
}
static std::wstring CodeLineText(int real) {         // a right-click copies the real line, not its wrapped piece
    std::wstring s;
    auto r = std::equal_range(g_codeLine.begin(), g_codeLine.end(), real);
    for (auto it = r.first; it != r.second; ++it) for (auto& run : g_code[it - g_codeLine.begin()]) s += run.text;
    return s;
}
static void DrawCode(const RECT& r) {
    Text(R(r.left + S(14), r.top + S(6), r.right, r.top + S(30)), L"COMMAND", C_DIM, fBold);
    int bw = TextW(L"Copy", fUI) + S(24);
    RECT cb = R(r.right - S(10) - bw, r.top + S(5), r.right - S(10), r.top + S(29));
    if (Button(cb, L"Copy")) CopyText(Crlf(widen(g_rows[g_sel].r.text)));
    RECT body = R(r.left + S(14), r.top + S(34), r.right, r.bottom - S(6));
    BuildCode(std::max(20, (int)((body.right - body.left - S(16)) / g_charW)));
    int rh = S(18), n = (int)g_code.size();
    Wheel(body, g_codeScroll, rh);
    g_codeScroll = std::max(0, std::min(g_codeScroll, n * rh - (int)(body.bottom - body.top)));
    PushClip(body);
    for (int i = g_codeScroll / rh; i < n; i++) {
        int y = body.top + i * rh - g_codeScroll;
        if (y >= body.bottom) break;
        for (auto& run : g_code[i]) { int x = body.left + (int)(run.at * g_charW + 0.5f); Text(R(x, y, body.right - S(10), y + rh), run.text, run.c, fCode); }
        g_codeHits.push_back({ R(body.left, std::max(y, (int)body.top), body.right - S(12), std::min(y + rh, (int)body.bottom)), g_codeLine[i] });
    }
    PopClip();
    Scrollbar(DRAG_SB_CODE, body, n * rh, g_codeScroll);
}
static void DrawDetails(const RECT& r) {
    FillRound(r, 6, C_PANEL);
    RECT close = R(r.right - S(34), r.top + S(5), r.right - S(10), r.top + S(29));
    if (Hover(close)) { FillRound(close, 4, C_HOVER); g_tipText = L"Close details (Esc)"; }
    Text(close, L"\xE711", Hover(close) ? C_TEXT : C_DIM, fIcon, DT_CENTER);
    if (Click(close)) Defer(A_DETAILS);
    if (g_sel < 0 || g_sel >= (int)g_rows.size()) {
        Text(r, L"Select a command above to see its details.", C_DIM, fUI, DT_CENTER);
        return;
    }
    int mid = r.left + (int)((r.right - r.left) * g_splitX);
    g_splitRectX = R(mid - S(3), r.top, mid + S(4), r.bottom);
    if (in.pressed && Pt(g_splitRectX, in.px, in.py) && !g_menuOpen) { g_dragId = DRAG_SPLIT_X; in.pressed = false; }
    if (g_dragId == DRAG_SPLIT_X && in.down) g_splitX = std::max(0.3f, std::min(0.8f, (float)(in.mx - r.left) / (r.right - r.left)));
    DrawCode(R(r.left, r.top, mid - S(2), r.bottom));
    Fill(R(mid, r.top + S(8), mid + 1, r.bottom - S(8)), g_dragId == DRAG_SPLIT_X || Hover(g_splitRectX) ? C_ACCENT : C_LINE);
    Text(R(mid + S(14), r.top + S(6), r.right - S(40), r.top + S(30)), L"DETAILS", C_DIM, fBold);
    RECT body = R(mid + S(4), r.top + S(34), r.right - 1, r.bottom - S(6));
    auto rows = DetailRows(g_rows[g_sel]);
    int rh = S(22), kw = S(160);
    Wheel(body, g_infoScroll, rh);
    g_infoScroll = std::max(0, std::min(g_infoScroll, (int)rows.size() * rh - (int)(body.bottom - body.top)));
    PushClip(body);
    for (size_t i = 0; i < rows.size(); i++) {
        int y = body.top + (int)i * rh - g_infoScroll;
        if (y + rh <= body.top || y >= body.bottom) continue;
        RECT row = R(body.left + S(6), y, body.right - S(14), y + rh);
        if (Hover(row) && Pt(body, in.mx, in.my)) FillRound(row, 4, Rgb(1, 1, 1, 0.055f));
        Text(R(row.left + S(8), y, row.left + kw, y + rh), rows[i].k, C_DIM, fUI);
        if (Hover(row) && Pt(body, in.mx, in.my) && TextW(rows[i].v, fUI) > row.right - S(6) - row.left - kw) g_tipText = rows[i].v.substr(0, 160);
        Text(R(row.left + kw, y, row.right - S(6), y + rh), rows[i].v, rows[i].c, fUI);
        g_copyHits.push_back({ R(row.left, std::max(y, (int)body.top), row.right, std::min(y + rh, (int)body.bottom)), rows[i].v });
    }
    PopClip();
    Scrollbar(DRAG_SB_INFO, body, (int)rows.size() * rh, g_infoScroll);
}

// ---------- footer: status | made by Nors
static void DrawFooter(int w, int h) {
    int fh = S(kFooterH), top = h - fh;
    Fill(R(0, top, w, h), C_PANEL);
    Fill(R(0, top, w, top + 1), C_LINE);
    std::wstring s;
    if (g_loading) s = g_total ? Fmt(L"Checking commands %d / %d", g_done.load(), g_total.load()) : L"Reading PowerShell records...";
    else {
        s = Fmt(L"Showing %zu / %zu   |   %d suspicious", g_view.size(), g_rows.size(), g_count[F_SUSPICIOUS]);
        if (!g_live) s += L"   |   " + g_source;
        if (!g_warning.empty()) s += L"   |   " + g_warning;
    }
    if (!g_flash.empty() && GetTickCount() - g_flashTick < 1600) s = g_flash;
    Text(R(S(kPad), top, w - S(260), h), s, C_DIM, fSmall);
    int wn = TextW(L"Nors", fUI), wb = TextW(L"made by ", fUI);
    RECT nors = R(w - S(kPad) - wn, top, w - S(kPad), h);
    Text(R(nors.left - wb, top, nors.left + 1, h), L"made by ", C_DIM, fUI);
    Text(R(nors.left, top, nors.right + 2, h), L"Nors", C_ACCENT, fUI);
    if (Hover(nors)) { Fill(R(nors.left, h - S(5), nors.right, h - S(4)), C_ACCENT); g_tipText = L"github.com/norsdev1"; }
    if (Click(nors)) Defer(A_URL, L"https://github.com/norsdev1");
}

// ---------- right-click menu
static void OpenMenu(int x, int y) {
    g_menuItems.clear();
    for (auto& h : g_rowHits) {
        if (!Pt(h.first, x, y) || !Pt(g_listBody, x, y) || h.second >= (int)g_rows.size()) continue;
        g_sel = h.second;
        const Row& f = g_rows[g_sel];
        g_menuItems = {
            { g_details ? L"Close details" : L"Show details", A_DETAILS, L"", true },
            { L"", 0, L"", false },
            { L"Copy command", 1, Crlf(widen(f.r.text)), true },
            { L"Copy decoded text", 1, DecodedText(f), f.r.encoded() },
            { L"Copy findings", 1, f.finding, !f.finding.empty() },
            { L"Copy details", 1, Summary(f), true },
            { L"", 0, L"", false },
            { L"Open script folder", A_OPEN, widen(f.r.script), g_live && f.r.script.size() > 3 && f.r.script[1] == ':' },
            { L"Open source folder", A_OPEN, widen(f.r.origin), g_live && f.r.origin.size() > 3 && f.r.origin[1] == ':' },
        };
        break;
    }
    if (g_menuItems.empty())
        for (auto& h : g_copyHits)
            if (Pt(h.first, x, y)) { g_menuItems = { { L"Copy", 1, h.second, !h.second.empty() } }; break; }
    if (g_menuItems.empty())
        for (auto& h : g_codeHits)
            if (Pt(h.first, x, y)) {
                const Row& f = g_rows[g_sel];
                g_menuItems = { { L"Copy line", 1, CodeLineText(h.second), true }, { L"Copy command", 1, Crlf(widen(f.r.text)), true }, { L"Copy decoded text", 1, DecodedText(f), f.r.encoded() } };
                break;
            }
    if (g_menuItems.empty()) { g_menuOpen = false; return; }
    int mw = S(150), mh = S(8);
    for (auto& it : g_menuItems) { mw = std::max(mw, TextW(it.label, fUI) + S(40)); mh += it.kind ? S(26) : S(9); }
    RECT rc; GetClientRect(g_hwnd, &rc);
    int mx = std::max(4, std::min(x, (int)rc.right - mw - 4)), my = std::max(4, std::min(y, (int)rc.bottom - mh - 4));
    g_menuRect = R(mx, my, mx + mw, my + mh);
    g_menuOpen = true;
}
static int MenuItemAt(int x, int y, RECT* out) {
    int iy = g_menuRect.top + S(4), hit = -1;
    for (int i = 0; i < (int)g_menuItems.size(); i++) {
        int ih = g_menuItems[i].kind ? S(26) : S(9);
        RECT r = R(g_menuRect.left + S(4), iy, g_menuRect.right - S(4), iy + ih);
        if (out) out[i] = r;
        if (hit < 0 && x >= 0 && Pt(r, x, y)) hit = i;
        iy += ih;
    }
    return hit;
}
static void MenuPress() {   // a press while the menu is open: run the item under it, or just close the menu
    int i = Pt(g_menuRect, in.px, in.py) ? MenuItemAt(in.px, in.py, nullptr) : -1;
    if (i >= 0) {
        const MenuItem& it = g_menuItems[i];
        if (!it.enabled || !it.kind) return;   // keep the menu open on a separator or a grey item
        if (it.kind == 1) CopyText(it.arg); else Defer(it.kind, it.arg);
    }
    g_menuOpen = false;
}
static void DrawMenu() {
    if (!g_menuOpen) return;
    FillRound(g_menuRect, 6, C_PANEL);
    StrokeRound(g_menuRect, 6, C_LINE);
    std::vector<RECT> rs(g_menuItems.size());
    int hot = Pt(g_menuRect, in.mx, in.my) ? MenuItemAt(in.mx, in.my, rs.data()) : (MenuItemAt(-1, -1, rs.data()), -1);
    for (size_t i = 0; i < g_menuItems.size(); i++) {
        const MenuItem& it = g_menuItems[i];
        RECT r = rs[i];
        if (!it.kind) { Fill(R(r.left + S(6), (r.top + r.bottom) / 2, r.right - S(6), (r.top + r.bottom) / 2 + 1), C_LINE); continue; }
        if ((int)i == hot && it.enabled) FillRound(r, 4, Alpha(C_ACCENT, 0.30f));
        Text(R(r.left + S(10), r.top, r.right - S(10), r.bottom), it.label, it.enabled ? C_TEXT : Alpha(C_DIM, 0.6f), fUI);
    }
}
static void DrawTip(int w, int h) {
    if (g_tipText.empty() || g_menuOpen) return;
    auto lines = SplitLines(g_tipText);
    int tw = 0;
    for (auto& l : lines) tw = std::max(tw, TextW(l, fUI));
    tw += S(20);
    int lh = S(18), th = (int)lines.size() * lh + S(12);
    int tx = std::max(4, std::min(in.mx + S(14), w - tw - 4)), ty = in.my + S(20);
    if (ty + th > h - 4) ty = in.my - th - S(6);
    RECT r = R(tx, ty, tx + tw, ty + th);
    FillRound(r, 5, C_HOVER);
    StrokeRound(r, 5, C_LINE);
    for (size_t i = 0; i < lines.size(); i++) Text(R(tx + S(10), ty + S(6) + (int)i * lh, tx + tw - S(6), ty + S(6) + (int)(i + 1) * lh), lines[i], C_TEXT, fUI);
}

static void Paint() {
    if (!EnsureTarget()) return;
    RECT rc; GetClientRect(g_hwnd, &rc);
    int w = rc.right, h = rc.bottom;
    g_rt->BeginDraw();
    g_rt->SetTransform(D2D1::Matrix3x2F::Identity());
    g_rt->Clear(C_BG);
    g_tipText.clear();
    g_copyHits.clear(); g_codeHits.clear();
    g_focusBuf = nullptr;
    g_focusClaimed = false;
    if (g_menuOpen && in.pressed) { MenuPress(); in.pressed = in.dbl = in.released = false; g_swallow = in.down; }   // a fast click is already released here
    bool clicked = in.pressed;
    bool acted = in.pressed || in.released || in.dbl || in.wheel;
    if (w > 0 && h > 0) {
        int barH = DrawTopBar(w);
        BuildView();
        int y = barH + S(8);
        int mainBottom = h - S(kFooterH) - S(6);
        g_splitRectY = g_splitRectX = R(0, 0, 0, 0);
        if (!g_details) DrawTable(R(S(kPad), y, w - S(kPad), mainBottom));
        else {
            int avail = std::max(1, mainBottom - y);
            int listH = std::max(S(120), std::min(avail - S(100), (int)(avail * g_split)));
            RECT list = R(S(kPad), y, w - S(kPad), y + listH);
            RECT splitter = R(S(kPad), list.bottom, w - S(kPad), list.bottom + S(8));
            g_splitRectY = splitter;
            if (in.pressed && Pt(splitter, in.px, in.py) && !g_menuOpen) { g_dragId = DRAG_SPLIT; in.pressed = false; }
            if (g_dragId == DRAG_SPLIT && in.down) g_split = std::max(0.2f, std::min(0.92f, (float)(in.my - y) / avail));
            DrawTable(list);
            DrawDetails(R(S(kPad), splitter.bottom, w - S(kPad), mainBottom));
        }
        DrawFooter(w, h);
        DrawMenu();
        DrawTip(w, h);
    }
    if (clicked && !g_focusClaimed) g_focus = 0;
    if (g_focus == 0) g_focusBuf = nullptr;
    in.pressed = in.released = in.dbl = false;
    in.wheel = 0;
    if (!in.down) g_dragId = 0;              // a fast click can be over before its drag starts
    if (acted) InvalidateRect(g_hwnd, nullptr, FALSE);   // a click changes things after they were drawn: draw the result
    if (g_rt->EndDraw() == (HRESULT)D2DERR_RECREATE_TARGET) DropTarget();
}

// ---------- PowerShell Bypass Checks window
#define WM_APP_CHECKS (WM_APP + 4)
static std::vector<Check> g_chk;
static bool g_chkRunning = false;
static int g_chkSel = 0, g_chkHover = -1, g_chkBtnHover = -1, g_chkScroll = 0;
static HWND g_chkWnd;
static ID2D1HwndRenderTarget* g_rtC;
static ID2D1SolidColorBrush* g_brC;

static void RunChecksAsync() {
    std::lock_guard<std::recursive_mutex> l(g_m);
    if (g_chkRunning) return;
    g_chkRunning = true;
    RecordFacts f;
    f.logTimes = g_logTimes;
    for (auto& r : g_rows) {
        if (r.r.windows || r.r.source == Source::File) continue;      // a script file on disk was not necessarily run
        std::wstring line = (r.r.time ? FmtTime(r.r.time) : L"no time") + L"  " + SourceName(r.r.source) + L"  ";
        for (size_t i = 0; i < r.command.size(); i += 100) line += (i ? L"\n    " : L"") + r.command.substr(i, 100);     // the window does not wrap lines
        for (auto& x : r.r.findings) if (x.cleaning && x.level >= ps::MEDIUM && r.r.engine.rfind("2.", 0) != 0) { f.cleaning.push_back(line + L"\n    " + widen(x.text)); break; }
        if (r.r.source == Source::Start && r.r.engine.rfind("2.", 0) == 0) f.oldEngine.push_back(line);
    }
    std::thread([f] {
        CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        auto* v = new std::vector<Check>();
        try { *v = RunChecks(f); } catch (...) {}
        PostMessageW(g_hwnd, WM_APP_CHECKS, 0, (LPARAM)v);
    }).detach();
}
struct ChkLayout { RECT table, details, rerun, close; int rowH, hdrH; };
static ChkLayout ChkLay() {
    RECT rc; GetClientRect(g_chkWnd, &rc);
    ChkLayout L;
    int p = S(10), n = std::max(4, (int)g_chk.size());
    L.hdrH = S(26); L.rowH = S(26);
    L.table = R(p, p, rc.right - p, p + L.hdrH + n * L.rowH + S(6));
    int by = rc.bottom - p - S(28);
    L.rerun = R(p, by, p + S(90), by + S(28));
    L.close = R(rc.right - p - S(90), by, rc.right - p, by + S(28));
    L.details = R(p, L.table.bottom + S(8), rc.right - p, by - S(8));
    return L;
}
static int ChkRowAt(const ChkLayout& L, int x, int y) {
    int i = (y - L.table.top - L.hdrH) / std::max(1, L.rowH);
    return Pt(L.table, x, y) && y >= L.table.top + L.hdrH && i >= 0 && i < (int)g_chk.size() ? i : -1;
}
static void PaintChk() {
    if (!g_rtC) {
        RECT rc; GetClientRect(g_chkWnd, &rc);
        auto props = D2D1::RenderTargetProperties(D2D1_RENDER_TARGET_TYPE_DEFAULT, D2D1::PixelFormat(), 96, 96);
        if (FAILED(g_d2d->CreateHwndRenderTarget(props, D2D1::HwndRenderTargetProperties(g_chkWnd, D2D1::SizeU(rc.right, rc.bottom)), &g_rtC))) return;
        g_rtC->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_CLEARTYPE);
        g_rtC->CreateSolidColorBrush(C_TEXT, &g_brC);
        if (!g_brC) { Rel(g_rtC); return; }
    }
    auto saveRt = g_rt; auto saveBr = g_br;   // the helpers draw on g_rt/g_br; point them at this window for now
    g_rt = g_rtC; g_br = g_brC;
    ChkLayout L = ChkLay();
    g_rt->BeginDraw();
    g_rt->SetTransform(D2D1::Matrix3x2F::Identity());
    g_rt->Clear(C_BG);
    FillRound(L.table, 6, C_PANEL);
    int cx[4] = { L.table.left + S(10), L.table.left + S(80), L.table.left + S(400), L.table.right - S(10) };
    const wchar_t* heads[3] = { L"Status", L"Check", L"Result" };
    for (int i = 0; i < 3; i++) Text(R(cx[i], L.table.top, cx[i + 1] - S(8), L.table.top + L.hdrH), heads[i], C_DIM, fBold);
    Fill(R(L.table.left, L.table.top + L.hdrH, L.table.right, L.table.top + L.hdrH + 1), C_LINE);
    if (g_chkRunning) Text(R(L.table.left, L.table.top + L.hdrH, L.table.right, L.table.bottom), L"Checking...", C_DIM, fUI, DT_CENTER);
    for (int i = 0; i < (int)g_chk.size() && !g_chkRunning; i++) {
        int y = L.table.top + L.hdrH + 1 + i * L.rowH;
        RECT row = R(L.table.left + 1, y, L.table.right - 1, y + L.rowH);
        if (i == g_chkSel) Fill(row, C_ROW_SEL); else if (i == g_chkHover) Fill(row, Rgb(1, 1, 1, 0.055f));
        const Check& c = g_chk[i];
        Col col = c.status == 0 ? C_GREEN : c.status == 1 ? C_RED : C_AMBER;
        Text(R(cx[0], y, cx[1] - S(8), y + L.rowH), c.status == 0 ? L"OK" : c.status == 1 ? L"FAIL" : L"WARN", col, fBold);
        Text(R(cx[1], y, cx[2] - S(8), y + L.rowH), c.name, col, fUI);
        Text(R(cx[2], y, cx[3], y + L.rowH), c.result, col, fUI);
    }
    FillRound(L.details, 6, C_PANEL);
    if (!g_chkRunning && g_chkSel >= 0 && g_chkSel < (int)g_chk.size()) {
        const Check& c = g_chk[g_chkSel];
        std::vector<std::wstring> lines = { c.name, std::wstring(50, L'-'), c.result, L"" };
        for (auto& l : SplitLines(c.detail)) lines.push_back(l);
        int lh = S(18), top = L.details.top + S(8);
        RECT area = R(L.details.left, top, L.details.right, L.details.bottom - S(6));
        int maxS = std::max(0, (int)lines.size() * lh - (int)(area.bottom - area.top));
        g_chkScroll = std::max(0, std::min(g_chkScroll, maxS));
        PushClip(area);
        for (size_t i = 0; i < lines.size(); i++) {
            int y = top + (int)i * lh - g_chkScroll;
            if (y + lh < area.top || y > area.bottom) continue;
            Col col = i == 1 ? C_LINE : (i == 0 ? C_TEXT : (lines[i].rfind(L"    ", 0) == 0 ? C_DIM : C_TEXT));
            Text(R(L.details.left + S(12), y, L.details.right - S(16), y + lh), lines[i], col, i == 0 ? fBold : fUI);
        }
        PopClip();
        if (maxS > 0) {
            int th = std::max(S(24), (int)((long long)(area.bottom - area.top) * (area.bottom - area.top) / ((int)lines.size() * lh)));
            int ty = area.top + (int)((long long)(area.bottom - area.top - th) * g_chkScroll / maxS);
            FillRound(R(area.right - S(9), ty, area.right - S(3), ty + th), 3, Rgb(0.20f, 0.22f, 0.28f));
        }
    }
    for (int i = 0; i < 2; i++) {
        RECT b = i == 0 ? L.rerun : L.close;
        bool hv = g_chkBtnHover == i;
        FillRound(b, 5, hv ? C_HOVER : C_PANEL);
        StrokeRound(b, 5, hv ? C_ACCENT : C_LINE);
        Text(b, i == 0 ? L"Refresh" : L"Close", hv ? C_TEXT : C_DIM, fUI, DT_CENTER);
    }
    if (g_rt->EndDraw() == (HRESULT)D2DERR_RECREATE_TARGET) { Rel(g_brC); Rel(g_rtC); }
    g_rt = saveRt; g_br = saveBr;
}
static LRESULT CALLBACK ChkProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
    case WM_PAINT: ValidateRect(h, nullptr); PaintChk(); return 0;
    case WM_ERASEBKGND: return 1;
    case WM_SIZE: if (g_rtC) g_rtC->Resize(D2D1::SizeU(LOWORD(l), HIWORD(l))); InvalidateRect(h, nullptr, FALSE); return 0;
    case WM_GETMINMAXINFO: ((MINMAXINFO*)l)->ptMinTrackSize = { (LONG)S(620), (LONG)S(520) }; return 0;
    case WM_MOUSEMOVE: {
        TRACKMOUSEEVENT t{ sizeof(t), TME_LEAVE, h, 0 }; TrackMouseEvent(&t);
        ChkLayout L = ChkLay();
        int x = GET_X_LPARAM(l), y = GET_Y_LPARAM(l);
        g_chkHover = ChkRowAt(L, x, y);
        g_chkBtnHover = Pt(L.rerun, x, y) ? 0 : Pt(L.close, x, y) ? 1 : -1;
        InvalidateRect(h, nullptr, FALSE);
        return 0;
    }
    case WM_MOUSELEAVE: g_chkHover = g_chkBtnHover = -1; InvalidateRect(h, nullptr, FALSE); return 0;
    case WM_LBUTTONDOWN: {
        ChkLayout L = ChkLay();
        int x = GET_X_LPARAM(l), y = GET_Y_LPARAM(l), i = ChkRowAt(L, x, y);
        if (i >= 0 && i != g_chkSel) { g_chkSel = i; g_chkScroll = 0; }
        if (Pt(L.rerun, x, y)) RunChecksAsync();
        if (Pt(L.close, x, y)) { PostMessageW(h, WM_CLOSE, 0, 0); return 0; }
        InvalidateRect(h, nullptr, FALSE);
        return 0;
    }
    case WM_MOUSEWHEEL: g_chkScroll -= GET_WHEEL_DELTA_WPARAM(w) * S(18) * 3 / WHEEL_DELTA; InvalidateRect(h, nullptr, FALSE); return 0;
    case WM_KEYDOWN:
        if (w == VK_ESCAPE) { DestroyWindow(h); return 0; }
        if ((w == VK_UP || w == VK_DOWN) && !g_chk.empty()) {
            g_chkSel = std::max(0, std::min((int)g_chk.size() - 1, g_chkSel + (w == VK_DOWN ? 1 : -1)));
            g_chkScroll = 0;
            InvalidateRect(h, nullptr, FALSE);
        }
        return 0;
    case WM_CLOSE: DestroyWindow(h); return 0;
    case WM_DESTROY: Rel(g_brC); Rel(g_rtC); g_chkWnd = nullptr; return 0;
    }
    return DefWindowProcW(h, m, w, l);
}
static void OpenChecks() {
    if (!g_chkWnd) {
        HINSTANCE inst = (HINSTANCE)GetWindowLongPtrW(g_hwnd, GWLP_HINSTANCE);
        g_chkWnd = CreateWindowExW(0, L"PowerShellParserChecks", L"PowerShell Bypass Checks", WS_OVERLAPPEDWINDOW,
                                   CW_USEDEFAULT, CW_USEDEFAULT, S(900), S(680), g_hwnd, nullptr, inst, nullptr);
        if (!g_chkWnd) return;
        BOOL dark = TRUE; DwmSetWindowAttribute(g_chkWnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(dark));
        ShowWindow(g_chkWnd, SW_SHOW);
    } else SetForegroundWindow(g_chkWnd);
    RunChecksAsync();
    InvalidateRect(g_chkWnd, nullptr, FALSE);
}

// ============================================================ window
static void SelectRelative(int d) {
    if (g_view.empty()) return;
    int pos = -1;
    for (int i = 0; i < (int)g_view.size(); i++) if (g_view[i] == g_sel) pos = i;
    pos = pos < 0 ? 0 : std::max(0, std::min((int)g_view.size() - 1, pos + d));
    g_sel = g_view[pos];
    g_infoScroll = g_codeScroll = 0;
    int viewH = g_listBody.bottom - g_listBody.top;
    if (pos * g_rowH < g_listScroll) g_listScroll = pos * g_rowH;
    if ((pos + 1) * g_rowH > g_listScroll + viewH) g_listScroll = (pos + 1) * g_rowH - viewH;
}

static std::wstring ExePath() { wchar_t p[MAX_PATH] = {}; GetModuleFileNameW(nullptr, p, MAX_PATH); return p; }

// crash log: if something still goes wrong, the user can send us this file
static LONG WINAPI CrashLog(EXCEPTION_POINTERS* ep) {
    std::wstring s = Fmt(L"PowerShellParser %ls crashed\r\n", APP_VERSION);
    SYSTEMTIME st; GetLocalTime(&st);
    s += Fmt(L"Time: %04u-%02u-%02u %02u:%02u:%02u\r\n", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    if (ep && ep->ExceptionRecord) {
        void* addr = ep->ExceptionRecord->ExceptionAddress;
        HMODULE mod = nullptr; wchar_t mn[MAX_PATH] = L"?";
        if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)addr, &mod)) GetModuleFileNameW(mod, mn, MAX_PATH);
        s += Fmt(L"Exception: 0x%08lX\r\nModule: %ls\r\nOffset: 0x%llX\r\n", ep->ExceptionRecord->ExceptionCode, mn, (unsigned long long)((ULONG_PTR)addr - (ULONG_PTR)mod));
    } else s += L"Unhandled C++ exception\r\n";
    std::string u = narrow(s);
    HANDLE h = CreateFileW((DirOf(ExePath()) + L"\\PowerShellParser-error.txt").c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) { DWORD wr; WriteFile(h, u.data(), (DWORD)u.size(), &wr, nullptr); CloseHandle(h); }
    return EXCEPTION_EXECUTE_HANDLER;
}

static LRESULT CALLBACK WndProc(HWND hw, UINT msg, WPARAM wp, LPARAM lp) {
    std::unique_lock<std::recursive_mutex> lock(g_m);
    switch (msg) {
    case WM_CREATE: g_hwnd = hw; SetTimer(hw, 1, 150, nullptr); return 0;
    case WM_SIZE: if (g_rt) g_rt->Resize(D2D1::SizeU(LOWORD(lp), HIWORD(lp))); g_menuOpen = false; InvalidateRect(hw, nullptr, FALSE); return 0;
    case WM_GETMINMAXINFO: { auto* mm = (MINMAXINFO*)lp; mm->ptMinTrackSize.x = S(1120); mm->ptMinTrackSize.y = S(640); return 0; }
    case WM_DPICHANGED: {
        g_scale = HIWORD(wp) / 96.0f; MakeFonts();
        RECT* r = (RECT*)lp;
        SetWindowPos(hw, nullptr, r->left, r->top, r->right - r->left, r->bottom - r->top, SWP_NOZORDER | SWP_NOACTIVATE);
        return 0;
    }
    case WM_SETCURSOR:
        if (LOWORD(lp) == HTCLIENT && !g_menuOpen) {
            POINT p; GetCursorPos(&p); ScreenToClient(hw, &p);
            if (g_dragId == DRAG_SPLIT || (!g_dragId && Pt(g_splitRectY, p.x, p.y))) { SetCursor(LoadCursor(nullptr, IDC_SIZENS)); return TRUE; }
            if (g_dragId == DRAG_SPLIT_X || (!g_dragId && Pt(g_splitRectX, p.x, p.y))) { SetCursor(LoadCursor(nullptr, IDC_SIZEWE)); return TRUE; }
            bool edge = g_dragId >= DRAG_COL;
            for (auto& e : g_colEdge) edge = edge || (!g_dragId && Pt(e, p.x, p.y));
            if (edge) { SetCursor(LoadCursor(nullptr, IDC_SIZEWE)); return TRUE; }
        }
        break;
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: { ValidateRect(hw, nullptr); Paint(); return 0; }
    case WM_DISPLAYCHANGE: InvalidateRect(hw, nullptr, FALSE); return 0;
    case WM_TIMER:
        if (g_loading || (GetTickCount() - g_flashTick < 1800)) InvalidateRect(hw, nullptr, FALSE);
        return 0;
    case WM_APP_ACTION: RunActions(); return 0;
    case WM_APP_LOADED:
        g_menuOpen = false; g_rowHits.clear(); g_copyHits.clear(); g_codeHits.clear();
        g_listScroll = g_infoScroll = g_codeScroll = 0; g_dirty = true; CountAll();
        BuildView();
        if (!g_view.empty()) g_sel = g_view[0];
        InvalidateRect(hw, nullptr, FALSE);
        return 0;
    case WM_APP_CHECKS: {
        auto* v = (std::vector<Check>*)lp;
        g_chk = std::move(*v); delete v;
        g_chkRunning = false; g_chkSel = 0; g_chkScroll = 0;
        if (g_chkWnd) InvalidateRect(g_chkWnd, nullptr, FALSE);
        return 0;
    }
    case WM_DROPFILES: {
        wchar_t p[2048] = L"";
        DragQueryFileW((HDROP)wp, 0, p, 2048); DragFinish((HDROP)wp);
        if (p[0] && !g_loading) { g_live = false; g_source = p; StartLoad(); }
        return 0;
    }
    case WM_MOUSEMOVE: {
        in.mx = GET_X_LPARAM(lp); in.my = GET_Y_LPARAM(lp);
        TRACKMOUSEEVENT t = { sizeof(t), TME_LEAVE, hw, 0 }; TrackMouseEvent(&t);
        InvalidateRect(hw, nullptr, FALSE); return 0;
    }
    case WM_MOUSELEAVE: if (!g_dragId) { in.mx = in.my = -1; InvalidateRect(hw, nullptr, FALSE); } return 0;
    case WM_LBUTTONDOWN: case WM_LBUTTONDBLCLK:
        in.mx = in.px = GET_X_LPARAM(lp); in.my = in.py = GET_Y_LPARAM(lp);
        in.down = true; in.pressed = true; if (msg == WM_LBUTTONDBLCLK) in.dbl = true;
        SetCapture(hw); InvalidateRect(hw, nullptr, FALSE); return 0;
    case WM_LBUTTONUP:
        in.mx = GET_X_LPARAM(lp); in.my = GET_Y_LPARAM(lp);
        in.down = false;
        if (!g_dragId && !g_swallow) in.released = true;
        g_swallow = false;
        g_dragId = 0; ReleaseCapture(); InvalidateRect(hw, nullptr, FALSE); return 0;
    case WM_CAPTURECHANGED: in.down = false; g_dragId = 0; return 0;
    case WM_RBUTTONDOWN: OpenMenu(GET_X_LPARAM(lp), GET_Y_LPARAM(lp)); InvalidateRect(hw, nullptr, FALSE); return 0;
    case WM_MOUSEWHEEL: {
        POINT p = { GET_X_LPARAM(lp), GET_Y_LPARAM(lp) }; ScreenToClient(hw, &p);
        in.mx = p.x; in.my = p.y; in.wheel += GET_WHEEL_DELTA_WPARAM(wp);
        g_menuOpen = false;
        InvalidateRect(hw, nullptr, FALSE); return 0;
    }
    case WM_CHAR:
        if (g_focus && g_focusBuf) {
            wchar_t ch = (wchar_t)wp;
            if (ch == 8) { if (!g_focusBuf->empty()) g_focusBuf->pop_back(); }
            else if (ch == 127) g_focusBuf->clear();       // ctrl+backspace
            else if (ch >= 32 && g_focusBuf->size() < 256) g_focusBuf->push_back(ch);
            g_listScroll = 0;
            InvalidateRect(hw, nullptr, FALSE);
        }
        return 0;
    case WM_KEYDOWN: {
        bool ctrl = GetKeyState(VK_CONTROL) < 0;
        if (wp == VK_ESCAPE) {
            if (g_menuOpen) g_menuOpen = false;
            else if (g_focusBuf && !g_focusBuf->empty()) g_focusBuf->clear();
            else if (g_focus) g_focus = 0;
            else g_details = false;
        }
        else if (wp == VK_F5) Defer(A_REFRESH);
        else if (ctrl && wp == 'F') g_focus = ID_SEARCH;
        else if (ctrl && wp == 'V' && g_focus && g_focusBuf) {
            if (OpenClipboard(hw)) {
                HANDLE h = GetClipboardData(CF_UNICODETEXT);
                const wchar_t* p = h ? (const wchar_t*)GlobalLock(h) : nullptr;
                if (p) { std::wstring t = p; GlobalUnlock(h); for (wchar_t ch : t) if (ch >= 32 && g_focusBuf->size() < 256) g_focusBuf->push_back(ch); }
                CloseClipboard();
            }
        }
        else if (wp == VK_RETURN && g_sel >= 0) Defer(A_DETAILS);
        else if (ctrl && wp == 'C' && !g_focus && g_sel >= 0 && g_sel < (int)g_rows.size()) CopyText(Summary(g_rows[g_sel]));
        else if (wp == VK_UP) SelectRelative(-1);
        else if (wp == VK_DOWN) SelectRelative(1);
        else if (wp == VK_PRIOR) SelectRelative(-10);
        else if (wp == VK_NEXT) SelectRelative(10);
        else if (wp == VK_HOME && !g_focus) SelectRelative(-1000000);
        else if (wp == VK_END && !g_focus) SelectRelative(1000000);
        InvalidateRect(hw, nullptr, FALSE);
        return 0;
    }
    case WM_DESTROY: PostQuitMessage(0); return 0;
    }
    lock.unlock();   // DefWindowProc runs the whole move/resize loop: the file checks must not wait for it
    return DefWindowProcW(hw, msg, wp, lp);
}

int WINAPI wWinMain(HINSTANCE hi, HINSTANCE, PWSTR, int) {
    SetUnhandledExceptionFilter(CrashLog);
    std::set_terminate([] { CrashLog(nullptr); TerminateProcess(GetCurrentProcess(), 1); });
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);   // no "insert a disk" popups from empty card readers
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &g_d2d);
    DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory), (IUnknown**)&g_dw);
    CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_IWICImagingFactory, (void**)&g_wic);
    if (!g_d2d || !g_dw) { MessageBoxW(nullptr, L"Could not start Direct2D.", APP_NAME, MB_ICONERROR); return 1; }

    WNDCLASSEXW wc{ sizeof(wc) };
    wc.style = CS_DBLCLKS;
    wc.lpfnWndProc = WndProc; wc.hInstance = hi;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hIcon = LoadIconW(hi, MAKEINTRESOURCEW(1));
    wc.hIconSm = wc.hIcon;
    wc.lpszClassName = L"PowerShellParser";
    RegisterClassExW(&wc);
    WNDCLASSEXW cc = wc;
    cc.lpfnWndProc = ChkProc; cc.lpszClassName = L"PowerShellParserChecks";
    RegisterClassExW(&cc);

    HDC sdc = GetDC(nullptr); g_scale = GetDeviceCaps(sdc, LOGPIXELSX) / 96.0f; ReleaseDC(nullptr, sdc);
    MakeFonts();
    HWND hw = CreateWindowExW(0, wc.lpszClassName, APP_NAME, WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, S(1400), S(820), nullptr, nullptr, hi, nullptr);
    if (!hw) return 1;
    typedef UINT(WINAPI * PFN_Dpi)(HWND);
    if (auto f = (PFN_Dpi)GetProcAddress(GetModuleHandleW(L"user32.dll"), "GetDpiForWindow")) { float s = f(hw) / 96.0f; if (s > 0 && s != g_scale) { g_scale = s; MakeFonts(); } }
    BOOL dark = TRUE;   // dark title bar (Win10 20H1+ / Win11)
    DwmSetWindowAttribute(hw, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(dark));

    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    g_live = argc < 2;
    if (!g_live) g_source = argv[1];
    // files can be dropped on the window, also from the not elevated Explorer
    DragAcceptFiles(hw, TRUE);
    for (UINT msg : { (UINT)WM_DROPFILES, (UINT)WM_COPYDATA, 0x0049u }) ChangeWindowMessageFilterEx(hw, msg, MSGFLT_ALLOW, nullptr);
    StartLoad();
    ShowWindow(hw, SW_SHOWDEFAULT);
    UpdateWindow(hw);
    MSG m;
    while (GetMessageW(&m, nullptr, 0, 0) > 0) { TranslateMessage(&m); DispatchMessageW(&m); }
    // Not ExitProcess: the C runtime then still destroys the globals, .
    // Nothing is left to save here, and background threads may still be using that data.
    TerminateProcess(GetCurrentProcess(), 0);
    return 0;
}
