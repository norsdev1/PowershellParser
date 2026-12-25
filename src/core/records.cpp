#include "records.hpp"
#include <algorithm>
#include <cstdlib>
#include <unordered_map>

namespace ps {

static std::string trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t\r\n"), b = s.find_last_not_of(" \t\r\n");
    return a == std::string::npos ? "" : s.substr(a, b - a + 1);
}
static std::vector<std::string> lines(const std::string& t) {
    std::vector<std::string> o;
    for (size_t p = 0; p < t.size();) {
        size_t e = std::min(t.find('\n', p), t.size());
        size_t z = e > p && t[e - 1] == '\r' ? e - 1 : e;
        o.push_back(t.substr(p, z - p)); p = e + 1;
    }
    return o;
}
static bool allDigits(const std::string& s) { return !s.empty() && s.find_first_not_of("0123456789") == std::string::npos; }
static bool has(const std::string& s, const char* x) { return s.find(x) != std::string::npos; }

static uint64_t fileTime(int y, int m, int d, int h, int mi, int s, uint64_t frac = 0) {
    if (y < 1601 || m < 1 || m > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || s > 60) return 0;
    int64_t yy = y - (m <= 2), era = yy / 400, yoe = yy - era * 400, doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1, doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    int64_t days = era * 146097 + doe - 719468 + 134774;    // since 1601
    return uint64_t(days * 86400 + h * 3600 + mi * 60 + s) * 10000000ULL + frac;
}
static uint64_t stamp14(const std::string& s) {              // 20261225043900
    if (s.size() != 14 || !allDigits(s)) return 0;
    auto n = [&](int a, int l) { return atoi(s.substr(a, l).c_str()); };
    return fileTime(n(0, 4), n(4, 2), n(6, 2), n(8, 2), n(10, 2), n(12, 2));
}

std::string userFromPath(const std::string& path) {
    std::string low = lower(path); for (char& c : low) if (c == '/') c = '\\';
    size_t p = low.find("\\users\\");
    if (p == std::string::npos) return "";
    p += 7; return path.substr(p, low.find('\\', p) - p);
}

// ------------------------------------------------------------ event XML
static std::string unxml(const std::string& s) {
    std::string o;
    for (size_t i = 0; i < s.size(); i++) {
        size_t e;
        if (s[i] != '&' || (e = s.find(';', i)) == std::string::npos || e - i > 9) { o += s[i]; continue; }
        std::string n = s.substr(i + 1, e - i - 1);
        if (n == "lt") o += '<'; else if (n == "gt") o += '>'; else if (n == "amp") o += '&'; else if (n == "quot") o += '"'; else if (n == "apos") o += '\'';
        else if (n.size() > 1 && n[0] == '#') {
            long c = n[1] == 'x' ? strtol(n.c_str() + 2, nullptr, 16) : atol(n.c_str() + 1);
            if (c < 0x80) o += (char)c; else o += '?';   // Windows writes other letters as they are
        } else { o += s[i]; continue; }
        i = e;
    }
    return o;
}
static std::string attr(const std::string& tag, const char* name) {
    std::string k = std::string(" ") + name + "=";
    size_t p = tag.find(k);
    if (p == std::string::npos || p + k.size() >= tag.size()) return "";
    p += k.size(); char q = tag[p]; size_t e = tag.find(q, p + 1);
    return e == std::string::npos ? "" : unxml(tag.substr(p + 1, e - p - 1));
}
Event parseEvent(const std::string& x) {
    Event v;
    for (size_t p = 0; (p = x.find('<', p)) != std::string::npos;) {
        size_t e = x.find('>', p);
        if (e == std::string::npos) break;
        std::string tag = x.substr(p + 1, e - p - 1);
        bool closed = !tag.empty() && tag.back() == '/';
        std::string name = tag.substr(0, tag.find_first_of(" /", 1));
        size_t next = closed ? std::string::npos : x.find('<', e);
        std::string body = next == std::string::npos ? "" : unxml(x.substr(e + 1, next - e - 1));
        if (name == "EventID") v.id = atoi(body.c_str());
        else if (name == "Level") v.level = atoi(body.c_str());
        else if (name == "Channel") { if (v.channel.empty()) v.channel = body; else v.data.push_back({ name, body }); }   // 104: the cleared log
        else if (name == "Computer") v.computer = body;
        else if (name == "Security") v.sid = attr(tag, "UserID");
        else if (name == "Execution") v.pid = attr(tag, "ProcessID");
        else if (name == "TimeCreated") {
            std::string t = attr(tag, "SystemTime");
            if (t.size() >= 19) {
                std::string f = t.size() > 20 && t[19] == '.' ? t.substr(20) : ""; f = f.substr(0, f.find_first_not_of("0123456789")); f.resize(7, '0');
                auto n = [&](int a, int l) { return atoi(t.substr(a, l).c_str()); };
                v.time = fileTime(n(0, 4), n(5, 2), n(8, 2), n(11, 2), n(14, 2), n(17, 2), strtoull(f.c_str(), nullptr, 10));
            }
        }
        else if (name == "Data") v.data.push_back({ attr(tag, "Name"), body });
        else if (name == "SubjectUserName") v.data.push_back({ name, body });
        p = next == std::string::npos ? e + 1 : next;
    }
    return v;
}

// "Key=value" or "Key = value" lines; a value can go on over the next lines
static std::vector<std::pair<std::string, std::string>> pairs(const std::string& t) {
    std::vector<std::pair<std::string, std::string>> o;
    for (auto& l : lines(t)) {
        size_t q = l.find('=');
        std::string k = q == std::string::npos ? "" : trim(l.substr(0, q));
        bool key = !k.empty() && k.size() < 40 && k.find_first_of("$\"'({;|") == std::string::npos;
        if (key) o.push_back({ k, trim(l.substr(q + 1)) });
        else if (!o.empty() && !trim(l).empty()) o.back().second += "\n" + l;
    }
    return o;
}
static std::string pick(const std::vector<std::pair<std::string, std::string>>& v, const char* key) {
    for (auto& p : v) if (p.first == key) return p.second;
    return "";
}
static std::string after(const std::string& t, const char* key) {      // rest of the line after key
    size_t p = t.find(key);
    if (p == std::string::npos) return "";
    p += std::char_traits<char>::length(key);
    return trim(t.substr(p, t.find('\n', p) - p));
}

// 4103: 'CommandInvocation(Get-Item): "Get-Item"' and 'ParameterBinding(Get-Item): name="Path"; value="C:\"'.
// The words are translated on some systems, so only the shape is used.
static std::string invocation(const std::string& payload) {
    std::string out;
    for (auto& l : lines(payload)) {
        size_t a = l.find('('), b = l.find("): ");
        if (a == std::string::npos || b == std::string::npos || b < a) { if (!out.empty() && !l.empty() && out.size() < 65536) out += "\n" + l; continue; }
        std::string cmd = l.substr(a + 1, b - a - 1), rest = l.substr(b + 3);
        if (cmd == "Out-Default" || cmd == "Out-LineOutput") continue;
        size_t sep = rest.find("\"; "), v = sep == std::string::npos ? sep : rest.find('"', sep + 3), n = rest.find('"');
        if (n == std::string::npos) continue;
        if (v == std::string::npos) { if (rest == "\"" + cmd + "\"") out += (out.empty() ? "" : " | ") + cmd; continue; }   // else an error message
        std::string name = rest.substr(n + 1, sep - n - 1), value = rest.substr(v + 1);
        if (!value.empty() && value.back() == '"') value.pop_back();
        out += " -" + name + (value.empty() ? "" : " \"" + value + "\"");
    }
    return trim(out);
}

static bool ofWindows(const Record& r) {
    static const char* own[] = { "prompt", "{ Set-StrictMode -Version 1; $_.PSMessageDetails }", "{ Set-StrictMode -Version 1; $_.ErrorCategory_Message }",
        "{ Set-StrictMode -Version 1; $_.OriginInfo }", "{ Set-StrictMode -Version 1; $this.Exception.InnerException.PSMessageDetails }", "$global:?", "exit" };
    std::string t = trim(r.text);
    if (r.source == Source::Script) for (auto* o : own) if (t == o) return true;
    std::string p = lower(r.script);
    if (has(p, "..")) return false;
    static const char* dirs[] = { ":\\windows\\system32\\windowspowershell\\v1.0\\modules\\", ":\\windows\\syswow64\\windowspowershell\\v1.0\\modules\\", ":\\program files\\powershell\\7\\modules\\",
        ":\\windows\\temp\\sdiag_" };          // Windows troubleshooters unpack their scripts here
    for (auto* d : dirs) if (p.find(d) == 1) return true;    // only administrators can write there
    return false;
}

void EventCollector::add(const Event& e) {
    Record r;
    r.time = e.time; r.user = e.sid; r.pid = e.pid; r.origin = e.channel + ", event " + std::to_string(e.id);
    if (e.id == 4104) {
        std::string id = e.get("ScriptBlockId");
        Block& b = blocks_[id];
        int n = atoi(e.get("MessageNumber").c_str());
        if (b.parts.empty()) { r.source = Source::Script; r.blockId = id; r.script = e.get("Path"); r.parts = std::max(1, atoi(e.get("MessageTotal").c_str())); b.r = r; }
        if (e.time < b.r.time) b.r.time = e.time;
        if (e.level == 3) b.r.warned = true;
        b.parts[n] = e.get("ScriptBlockText");
    } else if (e.id == 4103) {
        r.source = Source::Command;
        r.text = invocation(e.get("Payload"));
        if (r.text.empty()) return;
        auto c = pairs(e.get("ContextInfo"));
        // English names first, then the fixed place in the list for translated systems
        auto field = [&](const char* k, size_t i) { std::string v = pick(c, k); return !v.empty() || pick(c, "Severity") != "" || c.size() != 16 ? v : c[i].second; };
        r.host = field("Host Application", 4); r.engine = field("Engine Version", 5); r.script = field("Script Name", 10);
        std::string u = field("User", 13); if (!u.empty()) r.user = u;
        commands_.push_back(r);
    } else if (e.id == 800 || e.id == 400 || e.id == 403 || e.id == 600) {
        std::string ctx; for (auto& d : e.data) if (has(d.second, "HostId=")) ctx = d.second;
        r.host = after(ctx, "HostApplication=");
        // the command line can have several lines; EngineVersion always follows it
        size_t h = ctx.find("HostApplication="), v = ctx.rfind("EngineVersion=");
        if (h != std::string::npos && v != std::string::npos && v > h) { r.host = trim(ctx.substr(h + 16, v - h - 16)); r.engine = after(ctx.substr(v), "EngineVersion="); }
        // newer Windows versions leave the process and user out of this log's header
        if (r.pid == "0") r.pid.clear();
        if (e.id == 800) {
            r.source = Source::Command; r.script = after(ctx, "ScriptName=");
            std::string u = after(ctx, "UserId="); if (!u.empty()) r.user = u;
            r.text = e.data.empty() ? "" : trim(e.data[0].second);
            if (r.text.empty()) r.text = after(ctx, "CommandLine=");
            if (!r.text.empty() && !has(r.text, "HostId=")) commands_.push_back(r);
            return;
        }
        std::string id = after(ctx, "HostId=");
        if (id.empty() || r.host.empty()) return;
        r.source = Source::Start; r.text = r.host;
        auto it = starts_.find(id);
        if (it == starts_.end()) it = starts_.emplace(id, r).first;
        Record& s = it->second;
        if (e.time < s.time) { s.time = e.time; s.origin = r.origin; }
        if (e.id == 403) s.ended = e.time;
        if (s.engine.empty()) s.engine = r.engine;
        if (s.user.empty()) s.user = r.user;
    }
}
std::vector<Record> EventCollector::finish() {
    std::vector<Record> out;
    for (auto& b : blocks_) {
        Record& r = b.second.r;
        r.partsFound = (int)b.second.parts.size();
        int want = 1;
        for (auto& p : b.second.parts) {
            if (p.first > want) r.text += "\n# [part " + std::to_string(want) + (p.first - want > 1 ? "-" + std::to_string(p.first - 1) : "") + " is missing]\n";
            r.text += p.second; want = p.first + 1;
        }
        if (want <= r.parts) r.text += "\n# [the last " + std::to_string(r.parts - want + 1) + " part(s) are missing]";
        if (trim(r.text).empty()) continue;
        r.windows = ofWindows(r);
        out.push_back(std::move(r));
    }
    for (auto& s : starts_) out.push_back(std::move(s.second));
    for (auto& c : commands_) { c.windows = ofWindows(c); out.push_back(std::move(c)); }
    blocks_.clear(); starts_.clear(); commands_.clear();
    return out;
}

// ------------------------------------------------------------ history and transcripts
std::vector<Record> parseHistory(const std::string& bytes, const std::string& file, const std::string& user, uint64_t written) {
    std::vector<Record> out;
    std::string cur; int n = 0, from = 1; bool open = false;
    for (auto& l : lines(toUtf8(bytes))) {
        n++;
        if (!open) from = n;
        open = !l.empty() && l.back() == '`';           // the file marks a command over several lines this way
        cur += open ? l.substr(0, l.size() - 1) + "\n" : l;
        if (open) continue;
        if (!trim(cur).empty()) { Record r; r.text = cur; r.user = user; r.origin = file; r.order = r.line = from; out.push_back(r); }
        cur.clear();
    }
    if (!trim(cur).empty()) { Record r; r.text = cur; r.user = user; r.origin = file; r.order = r.line = from; out.push_back(r); }
    for (auto& r : out) r.before = written;
    if (!out.empty()) out.back().time = written;    // only the last command's time is known
    return out;
}

static bool stars(const std::string& l) { return l.size() >= 10 && l.find_first_not_of('*') == std::string::npos; }
bool isTranscript(const std::string& bytes) { auto l = lines(toUtf8(bytes.substr(0, 4096))); return !l.empty() && stars(l[0]); }
std::vector<Record> parseTranscript(const std::string& bytes, const std::string& file) {
    // The labels are translated ("Start time:"), so values are recognised by their form.
    std::vector<Record> out;
    auto l = lines(toUtf8(bytes));
    Record head; uint64_t when = 0; bool any = false;
    auto value = [](const std::string& s) { size_t p = s.find(": "); return p == std::string::npos ? "" : trim(s.substr(p + 2)); };
    auto flush = [&] { if (!any && head.time) { Record r = head; r.text = head.host.empty() ? "(empty transcript)" : head.host; out.push_back(r); } any = false; };
    for (size_t i = 0; i < l.size(); i++) {
        if (stars(l[i])) {
            size_t e = i + 1; while (e < l.size() && e < i + 40 && !stars(l[e])) e++;
            if (e >= l.size() || !stars(l[e])) continue;
            uint64_t t = 0; std::string user, host, pid, ver; int entries = 0;
            for (size_t k = i + 1; k < e; k++) {
                std::string v = value(l[k]); if (v.empty()) continue;
                entries++;
                if (uint64_t s = stamp14(v)) { if (!t) t = s; }
                else if (host.empty() && has(lower(v), ".exe")) host = v;
                else if (user.empty() && has(v, "\\") && !has(v, ":")) user = v;
                else if (pid.empty() && !host.empty() && allDigits(v)) pid = v;
                else if (ver.empty() && !pid.empty() && has(v, ".") && v.find_first_not_of("0123456789.") == std::string::npos) ver = v;
            }
            if (t && entries >= 4) {                    // a new session starts
                flush();
                head = Record(); head.source = Source::Transcript; head.origin = file;
                head.time = when = t; head.user = user; head.host = host; head.pid = pid; head.engine = ver;
                i = e;
            } else if (t && e - i == 2) {               // "Command start time", or the end of the session
                when = t; i = e;
            } else if (t) i = e;
            continue;
        }
        if (!head.time) continue;
        size_t p = l[i].compare(0, 2, "PS") == 0 ? l[i].find('>') : std::string::npos;
        if (p == std::string::npos || (p > 2 && l[i][2] != ' ')) continue;
        std::string cmd = trim(l[i].substr(p + 1));
        while (i + 1 < l.size() && l[i + 1].compare(0, 3, ">> ") == 0) cmd += "\n" + l[++i].substr(3);
        if (cmd.empty()) continue;
        Record r = head; r.text = cmd; r.time = when; r.line = (int)i + 1; r.order = (int)out.size();
        out.push_back(r); any = true;
    }
    flush();
    return out;
}

std::vector<Record> mergeRepeats(std::vector<Record> in) {
    std::vector<Record> out; std::unordered_map<std::string, size_t> seen;
    for (auto& r : in) {
        r.first = r.time;
        if (r.source != Source::History && r.source != Source::File) {
            auto ins = seen.emplace(std::to_string((int)r.source) + "\n" + r.user + "\n" + r.script + "\n" + r.text, out.size());
            if (!ins.second) {
                Record& o = out[ins.first->second];
                uint64_t first = std::min(o.first, r.first); int runs = o.runs + 1; bool warned = o.warned || r.warned;
                if (r.time > o.time) o = std::move(r);          // the row shows the newest run
                o.first = first; o.runs = runs; o.warned = warned;
                continue;
            }
        }
        out.push_back(std::move(r));
    }
    return out;
}

// ------------------------------------------------------------ findings
// Every group must match; "|" separates the choices of a group. "=x": x as a whole word.
struct Rule { int level; bool cleaning, wholeText; const char* text; std::vector<const char*> groups; };
static const char* FETCH = "downloadstring|downloadfile|downloaddata|openread(|invoke-webrequest|invoke-restmethod|=iwr|=irm|=curl|=wget|start-bitstransfer|net.webclient|httpclient|msxml2.xmlhttp|winhttp.winhttprequest";
static const char* RUN = "=iex|invoke-expression|scriptblock]::create|invokescript(|invokecommand.||| powershell|assembly]::load|::load(";
static const char* ERASE = "remove-item|=ri|=rm|=del|=erase|=rd|=rmdir|clear-content|=clc|clear-item|]::delete|.delete(|sdelete|move-item|rename-item|set-content|out-file|remove-itemproperty|clear-itemproperty|set-itemproperty|=reg delete|reg.exe delete";
static const std::vector<Rule>& rules() {
    static const std::vector<Rule> r = {
        // running hidden or downloaded code
        { HIGH, false, true, "Downloads code and runs it", { FETCH, RUN } },
        { MEDIUM, false, false, "Downloads a file or text", { FETCH } },
        { MEDIUM, false, false, "Downloads with a Windows tool", { "=certutil|bitsadmin|=mshta|=finger", "http|urlcache|/transfer" } },
        { HIGH, false, false, "Loads a program straight into memory", { "assembly]::load(|appdomain]::currentdomain.load(|assembly]::loadfrom(http|loadwithpartialname('system.management.automation" } },
        { HIGH, false, true, "Puts code into the memory of another program", { "writeprocessmemory|virtualallocex|createremotethread|ntcreatethreadex|rtlcreateuserthread|queueuserapc|ntmapviewofsection|setthreadcontext" } },
        { HIGH, false, true, "Runs code from memory it fills itself (shellcode)", { "virtualalloc|virtualprotect|getdelegateforfunctionpointer", "marshal]::copy|createthread|.invoke(" } },
        { MEDIUM, false, true, "Reads the memory of another program", { "readprocessmemory" } },
        { MEDIUM, false, true, "Controls the mouse or keyboard", { "mouse_event|keybd_event|=sendinput|setcursorpos|sendkeys|getasynckeystate" } },
        { LOW, false, true, "Compiles its own program code (Add-Type)", { "add-type", "dllimport|-memberdefinition|-typedefinition" } },
        { MEDIUM, false, false, "Runs a script in the background without a window", { "powershell|pwsh|start-process", "-windowstyle hidden|-windowstyle 1|-window hidden|-win hidden|-w hidden|-w 1 |-wi hidden" } },
        { LOW, false, false, "Skips the script execution policy", { "-executionpolicy bypass|-ep bypass|-ex bypass|-exec bypass|-exec unrestricted|-executionpolicy unrestricted|set-executionpolicy bypass|set-executionpolicy unrestricted|set-executionpolicy -executionpolicy bypass|set-executionpolicy -executionpolicy unrestricted" } },
        { HIGH, false, false, "Starts PowerShell 2.0, which does not log scripts", { "powershell", "-version 2|-ver 2|-v 2 |-v 2.0" } },
        // protection
        { HIGH, false, true, "Turns off the script scan of the antivirus (AMSI)", { "amsiutils|amsiinitfailed|amsiscanbuffer|amsiscanstring|amsicontext|amsisession" } },
        { HIGH, true, true, "Stops PowerShell from writing to the event log (ETW)", { "etweventwrite|psetwlogprovider|cachedgrouppolicysettings|=m_enabled", "getprocaddress|virtualprotect|nonpublic|setvalue(" } },
        { HIGH, false, false, "Turns off Microsoft Defender", { "set-mppreference|=mpcmdrun", "-disable|submitsamplesconsent|mapsreporting|-removedefinitions" } },
        { HIGH, false, false, "Adds a Microsoft Defender exclusion", { "add-mppreference|set-mppreference", "-exclusion" } },
        { MEDIUM, false, false, "Turns off the Windows firewall", { "netsh|set-netfirewallprofile", "state off|opmode disable|-enabled false|-enabled $false|-enabled 0" } },
        { HIGH, false, false, "Lets Windows load unsigned drivers", { "bcdedit", "testsigning|nointegritychecks|loadoptions|hypervisorlaunchtype" } },
        { MEDIUM, false, false, "Turns off memory integrity or the driver block list", { "hypervisorenforcedcodeintegrity|vulnerabledriverblocklistenable|enablevirtualizationbasedsecurity" } },
        // recording of PowerShell itself
        { HIGH, true, false, "Deletes or changes the PowerShell history file", { "consolehost_history|historysavepath|\\psreadline", ERASE } },
        { HIGH, true, false, "Turns off the PowerShell history", { "set-psreadlineoption|psreadlineoption", "savenothing|-historysavepath|-maximumhistorycount 0" } },
        { HIGH, true, false, "Unloads the module that saves the history", { "remove-module|=rmo", "psreadline" } },
        { LOW, true, false, "Clears the history of this window (Clear-History)", { "clear-history|=clhy" } },
        { HIGH, true, false, "Changes PowerShell logging", { "scriptblocklogging|modulelogging|\\transcription", "set-itemproperty|new-itemproperty|=sp|remove-item|reg add|reg.exe add|reg delete|reg.exe delete|setvalue(" } },
        // other traces
        { HIGH, true, false, "Clears or changes an event log", { "clear-eventlog|remove-eventlog|limit-eventlog|=wevtutil cl|wevtutil.exe cl|wevtutil clear-log|wevtutil sl|wevtutil.exe sl|wevtutil set-log|.clearlog(|eventlog]::delete" } },
        { HIGH, true, false, "Deletes event log files", { "\\winevt\\logs", ERASE } },
        { HIGH, true, false, "Deletes the change journal of a drive (USN)", { "fsutil", "deletejournal" } },
        { HIGH, true, false, "Deletes Prefetch files", { "\\prefetch|prefetch\\|enableprefetcher|enable-mmagent|disable-mmagent", "=mmagent|disable-mmagent|enableprefetcher|remove-item|=ri|=rm|=del|=erase|=rd|=rmdir|]::delete|.delete(|sdelete" } },
        { HIGH, true, false, "Deletes the Amcache or Shimcache", { "amcache|recentfilecache|appcompatcache|shimcache|shimflushcache", "remove-item|=ri|=rm|=del|=erase|]::delete|.delete(|remove-itemproperty|clear-itemproperty|reg delete|reg.exe delete|shimflushcache|baseflushappcompatcache" } },
        { HIGH, true, false, "Deletes program history from the registry", { "userassist|\\bam\\|\\dam\\|muicache|appcompatflags|recentdocs|bagmru|shellbags|runmru|typedpaths|opensavepidlmru|lastvisitedpidlmru|featureusage", ERASE } },
        { MEDIUM, true, false, "Deletes recent files or jump lists", { "\\recent|automaticdestinations|customdestinations|activitiescache", "remove-item|=ri|=rm|=del|=erase|=rd|=rmdir|]::delete|.delete(" } },
        { MEDIUM, true, false, "Deletes temporary files", { "$env:temp|%temp%|\\temp\\|\\windows\\temp", "remove-item|=ri|=rm|=del|=erase|=rd|=rmdir|]::delete" } },
        { MEDIUM, true, false, "Empties the Recycle Bin", { "clear-recyclebin|$recycle.bin", "clear-recyclebin|remove-item|=rd|=rmdir|=rm|=del" } },
        { HIGH, true, false, "Deletes shadow copies (old versions of files)", { "vssadmin|win32_shadowcopy|=shadowcopy|=diskshadow", "delete|remove-ciminstance|remove-wmiobject|resize" } },
        { HIGH, true, false, "Overwrites free or deleted space", { "=cipher|cipher.exe|=sdelete|sdelete64|format-volume", "/w|sdelete|-full" } },
        { HIGH, true, false, "Stops a service that records activity", { "stop-service|set-service|=spsv|sc stop|sc.exe stop|sc config|sc.exe config|sc delete|sc.exe delete|net stop|net1 stop|taskkill|stop-process", "=pcasvc|=sysmain|=diagtrack|=eventlog|=bam|=dps|=dusmsvc|=cdpsvc|=cdpusersvc|=appinfo|=wsearch|=schedule|=vss" } },
        { HIGH, false, false, "Stops a protection service", { "stop-service|set-service|=spsv|sc stop|sc.exe stop|sc config|sc.exe config|sc delete|sc.exe delete|net stop|net1 stop", "=windefend|=wdnissvc|=securityhealthservice|=wscsvc|=mpssvc|=sense" } },
        { MEDIUM, true, false, "Changes the PC clock", { "set-date -|set-date '|set-date \"|set-date (|set-timezone|=w32tm /config" } },
        { HIGH, true, false, "Changes the dates of a file", { ".creationtime|.lastwritetime|.lastaccesstime|setcreationtime|setlastwritetime|setlastaccesstime", "time =|time=|timeutc =|timeutc=|setcreationtime|setlastwritetime|setlastaccesstime" } },
        { LOW, true, false, "Removes the \"downloaded from the internet\" mark", { "unblock-file|zone.identifier" } },
        // cheats
        { HIGH, false, false, "Has a cheat related word", { "=aimbot|=triggerbot|=wallhack|=silentaim|=norecoil|=no-recoil|=spinbot|=godmode|=modmenu|=mod menu|=hwid spoofer|=spoofer|=kdmapper|=dll injector|=cheat|=cheats|=cheat engine|=executor|=redengine|=eulen|=susano|=skript.gg|=tzx" } },
        { MEDIUM, false, false, "Runs something from a temporary or download folder", { "start-process|=saps|& |invoke-item|=ii|rundll32|regsvr32|-file ", "\\appdata\\local\\temp\\|$env:temp|\\downloads\\|\\users\\public\\|$recycle.bin", ".exe|.dll|.ps1|.bat|.scr" } },
    };
    return r;
}
static bool wordChar(char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || (unsigned char)c >= 0x80; }
static bool find(const std::string& t, const char* p, size_t n) {
    bool word = n && *p == '=';
    std::string k(p + word, n - word);
    for (size_t at = 0; (at = t.find(k, at)) != std::string::npos; at++) {
        if (!word) return true;
        char a = at ? t[at - 1] : ' ', b = at + n - 1 < t.size() ? t[at + n - 1] : ' ';
        // "-rm", "$rm", "x.rm" and "rm-x" are other names
        if (!wordChar(a) && !wordChar(b) && a != '$' && a != '-' && a != '.' && b != '-') return true;
    }
    return false;
}
static bool any(const std::string& t, const char* group) {
    for (const char* p = group; *p;) {
        const char* e = p; if (*e == '|') e++;               // "||x" is a choice that starts with a pipe
        while (*e && *e != '|') e++;
        if (find(t, p, size_t(e - p))) return true;
        p = *e ? e + 1 : e;
    }
    return false;
}
static bool all(const std::string& t, const Rule& r) { for (auto* g : r.groups) if (!any(t, g)) return false; return true; }

void analyse(Record& r) {
    r.layers = decodeAll(r.text); r.findings.clear();
    std::vector<std::string> texts{ lower(r.text) };
    std::string plain = lower(simplify(r.text).text);
    if (plain != texts[0]) texts.push_back(plain);
    for (auto& l : r.layers) texts.push_back(lower(l.text));
    for (auto& t : texts) {                                  // one space between words; new lines stay
        std::string o; for (char c : t) { if (c == '\t' || c == '\r') c = ' '; if (c != ' ' || o.empty() || o.back() != ' ') o += c; }
        t.swap(o);
    }
    for (auto& rule : rules()) {
        bool hit = false;
        for (auto& t : texts) {
            if (!all(t, rule)) continue;
            if (rule.wholeText || rule.groups.size() == 1) hit = true;
            else for (auto& l : lines(t)) if (all(l, rule)) { hit = true; break; }
            if (hit) break;
        }
        if (hit) r.findings.push_back({ rule.level, rule.cleaning, rule.text });
    }
    // the second rule only repeats the first
    auto is = [&](const char* s) { return std::find_if(r.findings.begin(), r.findings.end(), [&](const Finding& f) { return f.text == s; }); };
    if (is("Downloads code and runs it") != r.findings.end()) { auto d = is("Downloads a file or text"); if (d != r.findings.end()) r.findings.erase(d); }
    bool base = false, simple = false, program = false;
    for (auto& l : r.layers) { base = base || l.kind.rfind("Base64", 0) == 0; simple = simple || l.kind == "Simplified"; program = program || has(l.kind, "Windows program"); }
    if (program) r.findings.push_back({ HIGH, false, "Has a hidden Windows program inside" });
    if (base) r.findings.push_back({ MEDIUM, false, "Has encoded (Base64) text" });
    if (simple) r.findings.push_back({ MEDIUM, false, "Written so that it is hard to read" });
    if (r.source == Source::Start && r.engine.rfind("2.", 0) == 0) r.findings.push_back({ HIGH, true, "Ran as PowerShell 2.0, which does not log scripts" });
    if (r.warned) r.findings.push_back({ MEDIUM, false, "Windows logged this script as suspicious" });
    if (r.windows) for (auto& f : r.findings) f.level = std::max<int>(LOW, f.level - 1);    // Windows' own modules use many of these for normal work
    std::stable_sort(r.findings.begin(), r.findings.end(), [](const Finding& a, const Finding& b) { return a.level > b.level; });
}

}
