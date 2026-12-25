// Event log reading on top of the Windows Event Log API.
#pragma once
#include "win.hpp"
#include <winevt.h>

// Reads the events of a log (or .evtx file) that match an XPath query, newest first. ok is false if the log cannot be opened.
struct EventQuery { bool ok = false, cut = false; DWORD error = 0; };
template <class F> EventQuery readEvents(const std::wstring& log, bool file, const wchar_t* xpath, size_t limit, F each) {
    EventQuery q;
    EVT_HANDLE h = EvtQuery(nullptr, log.c_str(), xpath, (file ? EvtQueryFilePath : EvtQueryChannelPath) | EvtQueryReverseDirection);
    if (!h) { q.error = GetLastError(); return q; }
    q.ok = true;
    std::vector<wchar_t> buf(32768);
    size_t n = 0;
    for (;;) {
        EVT_HANDLE ev[64]; DWORD got = 0;
        if (!EvtNext(h, 64, ev, INFINITE, 0, &got)) { q.error = GetLastError(); if (q.error == ERROR_NO_MORE_ITEMS) q.error = 0; break; }
        for (DWORD i = 0; i < got; i++) {
            DWORD used = 0, props = 0;
            BOOL ok = n < limit && EvtRender(nullptr, ev[i], EvtRenderEventXml, DWORD(buf.size() * 2), buf.data(), &used, &props);
            if (!ok && n < limit && GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
                buf.resize(used / 2 + 1);
                ok = EvtRender(nullptr, ev[i], EvtRenderEventXml, DWORD(buf.size() * 2), buf.data(), &used, &props);
            }
            EvtClose(ev[i]);
            if (ok) { n++; each(ps::parseEvent(narrow(std::wstring(buf.data(), used / 2 ? used / 2 - 1 : 0)))); }
        }
        if (n >= limit) { q.cut = true; break; }
    }
    EvtClose(h);
    return q;
}
