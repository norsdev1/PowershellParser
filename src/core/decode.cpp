#include "decode.hpp"
#include <algorithm>
#include <cstdlib>
#include <cstring>

namespace ps {

static const size_t MAX_TEXT = 8u << 20;    // decoded text above this is cut off: a small payload can unpack to gigabytes

static bool alpha(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || (unsigned char)c >= 0x80; }
static bool digit(char c) { return c >= '0' && c <= '9'; }
static bool space(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

std::string lower(std::string s) {
    for (char& c : s) if (c >= 'A' && c <= 'Z') c += 32;
    return s;
}

// ------------------------------------------------------------ base64, deflate, text encodings
std::string base64(const std::string& s) {
    std::string out;
    uint32_t v = 0; int bits = 0; size_t n = 0; bool end = false;
    for (char c : s) {
        int d;
        if (c >= 'A' && c <= 'Z') d = c - 'A';
        else if (c >= 'a' && c <= 'z') d = c - 'a' + 26;
        else if (digit(c)) d = c - '0' + 52;
        else if (c == '+') d = 62;
        else if (c == '/') d = 63;
        else if (c == '=') { end = true; continue; }
        else if (space(c)) continue;
        else return "";
        if (end) return "";
        n++;
        v = v << 6 | (uint32_t)d; bits += 6;
        if (bits >= 8) { bits -= 8; out += char(v >> bits & 0xFF); }
    }
    return n % 4 == 1 ? "" : out;
}

namespace {
struct Bits {
    const std::string& s; size_t p; uint32_t hold = 0; int n = 0; bool bad = false;
    int get(int c) {
        while (n < c) { if (p >= s.size()) { bad = true; return 0; } hold |= (uint32_t)(unsigned char)s[p++] << n; n += 8; }
        int v = int(hold & ((1u << c) - 1)); hold >>= c; n -= c; return v;
    }
};
struct Huff {
    int count[16] = {}; std::vector<int> sym;
    void build(const int* len, int n) {
        std::fill(count, count + 16, 0);
        for (int i = 0; i < n; i++) count[len[i]]++;
        count[0] = 0;
        int off[16] = {}; for (int i = 1; i < 15; i++) off[i + 1] = off[i] + count[i];
        sym.assign(n, 0);
        for (int i = 0; i < n; i++) if (len[i]) sym[off[len[i]]++] = i;
    }
    int read(Bits& b) const {
        int code = 0, first = 0, idx = 0;
        for (int l = 1; l < 16; l++) {
            code |= b.get(1);
            if (b.bad) return -1;
            if (code - first < count[l]) { size_t k = size_t(idx + code - first); return k < sym.size() ? sym[k] : -1; }
            idx += count[l]; first = (first + count[l]) << 1; code <<= 1;
        }
        return -1;
    }
};
}
bool inflate(const std::string& in, size_t pos, std::string& out, size_t limit) {
    static const int LB[] = { 3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258 };
    static const int LE[] = { 0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0 };
    static const int DB[] = { 1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577 };
    static const int DE[] = { 0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13 };
    Bits b{ in, pos };
    for (bool last = false; !last;) {
        last = b.get(1); int type = b.get(2);
        if (b.bad || type == 3) return false;
        if (type == 0) {
            b.hold = 0; b.n = 0;
            if (b.p + 4 > in.size()) return false;
            size_t len = (unsigned char)in[b.p] | (unsigned char)in[b.p + 1] << 8; b.p += 4;
            if (b.p + len > in.size()) return false;
            out.append(in, b.p, len); b.p += len;
            if (out.size() > limit) return true;
            continue;
        }
        Huff lit, dist; int len[320] = {};
        if (type == 1) {
            for (int i = 0; i < 288; i++) len[i] = i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8;
            lit.build(len, 288);
            std::fill(len, len + 30, 5); dist.build(len, 30);
        } else {
            static const int ORD[] = { 16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15 };
            int nl = b.get(5) + 257, nd = b.get(5) + 1, nc = b.get(4) + 4, cl[19] = {};
            if (b.bad || nl > 286 || nd > 30) return false;
            for (int i = 0; i < nc; i++) cl[ORD[i]] = b.get(3);
            Huff h; h.build(cl, 19);
            for (int i = 0; i < nl + nd;) {
                int s = h.read(b);
                if (s < 0) return false;
                if (s < 16) { len[i++] = s; continue; }
                int prev = 0, rep;
                if (s == 16) { if (!i) return false; prev = len[i - 1]; rep = 3 + b.get(2); }
                else rep = s == 17 ? 3 + b.get(3) : 11 + b.get(7);
                if (b.bad || i + rep > nl + nd) return false;
                while (rep--) len[i++] = prev;
            }
            lit.build(len, nl); dist.build(len + nl, nd);
        }
        for (;;) {
            int s = lit.read(b);
            if (s < 0 || s > 285) return false;
            if (s == 256) break;
            if (s < 256) { out += (char)s; if (out.size() > limit) return true; continue; }
            int l = LB[s - 257] + b.get(LE[s - 257]), d = dist.read(b);
            if (d < 0 || d > 29) return false;
            size_t back = size_t(DB[d] + b.get(DE[d]));
            if (b.bad || back > out.size()) return false;
            for (size_t from = out.size() - back; l--; from++) out += out[from];
            if (out.size() > limit) return true;
        }
    }
    return true;
}

static void putUtf8(std::string& o, uint32_t c) {
    if (c < 0x80) o += (char)c;
    else if (c < 0x800) { o += char(0xC0 | c >> 6); o += char(0x80 | (c & 63)); }
    else if (c < 0x10000) { o += char(0xE0 | c >> 12); o += char(0x80 | (c >> 6 & 63)); o += char(0x80 | (c & 63)); }
    else if (c < 0x110000) { o += char(0xF0 | c >> 18); o += char(0x80 | (c >> 12 & 63)); o += char(0x80 | (c >> 6 & 63)); o += char(0x80 | (c & 63)); }
}
static std::string fromUtf16(const std::string& b, size_t i, bool big) {
    std::string o;
    auto at = [&](size_t k) { return uint32_t(big ? (unsigned char)b[k] << 8 | (unsigned char)b[k + 1] : (unsigned char)b[k + 1] << 8 | (unsigned char)b[k]); };
    for (; i + 1 < b.size(); i += 2) {
        uint32_t c = at(i);
        if (c >= 0xD800 && c < 0xDC00 && i + 3 < b.size() && at(i + 2) >= 0xDC00 && at(i + 2) < 0xE000) { c = 0x10000 + ((c - 0xD800) << 10) + (at(i + 2) - 0xDC00); i += 2; }
        putUtf8(o, c >= 0xD800 && c < 0xE000 ? 0xFFFD : c);
    }
    return o;
}
static bool looksUtf16(const std::string& b) {
    if (b.size() < 4 || b.size() % 2) return false;
    size_t zero = 0; for (size_t i = 1; i < b.size(); i += 2) zero += b[i] == 0;
    return zero * 4 >= b.size() / 2 * 3;     // Turkish and similar letters have a high byte, so not every one is zero
}
std::string toUtf8(const std::string& b) {
    auto u = [&](size_t i) { return i < b.size() ? (unsigned char)b[i] : 0; };
    if (u(0) == 0xFF && u(1) == 0xFE) return fromUtf16(b, 2, false);
    if (u(0) == 0xFE && u(1) == 0xFF) return fromUtf16(b, 2, true);
    if (u(0) == 0xEF && u(1) == 0xBB && u(2) == 0xBF) return b.substr(3);
    if (looksUtf16(b)) return fromUtf16(b, 0, false);
    return b;
}
static bool printable(const std::string& s) {
    if (s.empty()) return false;
    size_t bad = 0;
    for (size_t i = 0; i < s.size();) {
        unsigned char c = s[i];
        int n = c < 0x80 ? 1 : c >= 0xC2 && c < 0xE0 ? 2 : c >= 0xE0 && c < 0xF0 ? 3 : c >= 0xF0 && c < 0xF5 ? 4 : 0;
        if (!n || i + n > s.size() || (c < 32 && !space(c))) { bad++; i++; continue; }
        for (int k = 1; k < n; k++) if (((unsigned char)s[i + k] & 0xC0) != 0x80) { bad++; break; }
        i += n;
    }
    return bad * 50 <= s.size();
}

// ------------------------------------------------------------ tokens
static std::string unescapeDouble(const std::string& s, bool& constant) {
    std::string o;
    for (size_t i = 0; i < s.size(); i++) {
        char c = s[i];
        if (c == '`' && i + 1 < s.size()) {
            char e = s[++i];
            o += e == 'n' ? '\n' : e == 'r' ? '\r' : e == 't' ? '\t' : e == '0' ? ' ' : e;
        } else if (c == '"' && i + 1 < s.size() && s[i + 1] == '"') { o += '"'; i++; }
        else { if (c == '$' && i + 1 < s.size() && (alpha(s[i + 1]) || s[i + 1] == '(' || s[i + 1] == '{')) constant = false; o += c; }
    }
    return o;
}
static size_t dash(const std::string& s, size_t i) {    // PowerShell takes the long dashes too
    if (s[i] == '-') return 1;
    return s.compare(i, 2, "\xE2\x80") == 0 && i + 2 < s.size() && (unsigned char)s[i + 2] >= 0x93 && (unsigned char)s[i + 2] <= 0x95 ? 3 : 0;
}
std::vector<Token> lex(const std::string& s) {
    std::vector<Token> t;
    size_t i = 0, n = s.size();
    auto add = [&](Tok k, size_t e) { t.push_back({ k, s.substr(i, e - i), "" }); i = e; };
    auto word = [&](size_t e) { while (e < n && (alpha(s[e]) || digit(s[e]) || (s[e] == '`' && e + 1 < n && (alpha(s[e + 1]) || digit(s[e + 1]))) || (s[e] == '-' && e + 1 < n && alpha(s[e + 1])))) e++; return e; };
    while (i < n) {
        char c = s[i], c2 = i + 1 < n ? s[i + 1] : 0;
        size_t e = i + 1;
        if (space(c)) { while (e < n && space(s[e])) e++; add(Tok::Space, e); }
        else if (c == '`' && (c2 == '\n' || c2 == '\r')) { add(Tok::Space, i + 2); }
        else if (c == '<' && c2 == '#') { e = s.find("#>", i + 2); add(Tok::Comment, e == std::string::npos ? n : e + 2); }
        else if (c == '#' && (i == 0 || space(s[i - 1]) || strchr(";(){}|,", s[i - 1]))) { e = s.find('\n', i); add(Tok::Comment, e == std::string::npos ? n : e); }
        else if (c == '@' && (c2 == '\'' || c2 == '"') && i + 2 < n && (s[i + 2] == '\n' || s[i + 2] == '\r')) {   // here-string
            size_t from = s.find('\n', i); std::string end = std::string("\n") + c2 + "@";
            size_t to = from == std::string::npos ? from : s.find(end, from);
            size_t stop = to == std::string::npos ? n : to + 3;
            std::string v = to == std::string::npos ? "" : s.substr(from + 1, to > from ? to - from - 1 : 0);
            add(Tok::String, stop);
            t.back().constant = to != std::string::npos;
            if (c2 == '"') { bool k = t.back().constant; t.back().value = unescapeDouble(v, k); t.back().constant = k; } else t.back().value = v;
        }
        else if (c == '\'' || c == '"') {
            while (e < n) {
                if (c == '"' && s[e] == '`') { e += 2; continue; }
                if (s[e] == c) { if (e + 1 < n && s[e + 1] == c) { e += 2; continue; } break; }
                e++;
            }
            bool closed = e < n; e = std::min(e, n);
            std::string v = s.substr(i + 1, e - i - 1);
            add(Tok::String, closed ? e + 1 : n);
            bool k = closed;
            if (c == '"') v = unescapeDouble(v, k);
            else { std::string o; for (size_t j = 0; j < v.size(); j++) { o += v[j]; if (v[j] == '\'') j++; } v = o; }
            t.back().value = v; t.back().constant = k;
        }
        else if (c == '$' && c2 == '{') { e = s.find('}', i); add(Tok::Variable, e == std::string::npos ? n : e + 1); }
        else if (c == '$' && (alpha(c2) || digit(c2) || (c2 && strchr("?^$", c2)))) {
            e = i + 2; while (e < n && (alpha(s[e]) || digit(s[e]) || (s[e] == ':' && e + 1 < n && alpha(s[e + 1])))) e++;
            add(Tok::Variable, e);
        }
        else if (c == '[' && alpha(c2)) {
            e = i + 1; while (e < n && (alpha(s[e]) || digit(s[e]) || strchr(".`, ", s[e]))) e++;
            if (e + 1 < n && s[e] == '[' && s[e + 1] == ']') e += 2;
            if (e < n && s[e] == ']') add(Tok::Type, e + 1); else add(Tok::Op, i + 1);
            if (t.back().kind == Tok::Type) for (char x : t.back().raw) if (x != '`' && x != ' ') t.back().value += x;
        }
        else if (size_t d = dash(s, i)) {
            if (i + d < n && alpha(s[i + d]) && dash(s, i + d) == 0) add(Tok::Param, word(i + d)); else add(Tok::Op, i + d);
        }
        else if (digit(c)) {
            if (c == '0' && (c2 == 'x' || c2 == 'X')) { e = i + 2; while (e < n && isxdigit((unsigned char)s[e])) e++; }
            else while (e < n && (digit(s[e]) || (s[e] == '.' && e + 1 < n && digit(s[e + 1])))) e++;
            if (e < n && alpha(s[e])) add(Tok::Word, word(e)); else add(Tok::Number, e);
        }
        else if (alpha(c) || (c == '`' && alpha(c2))) add(Tok::Word, word(e));
        else add(Tok::Op, e);
        Token& k = t.back();
        if (k.kind == Tok::Word || k.kind == Tok::Param) { for (char x : k.raw) if (x != '`') k.value += x; k.changed = k.value != k.raw; }
    }
    return t;
}

// ------------------------------------------------------------ simplifying
static Token literal(const std::string& v, bool chars = false) {
    Token t{ Tok::String, "", v }; t.constant = true; t.chars = chars; t.changed = true; return t;
}
static bool isOp(const Token& t, char c) { return t.kind == Tok::Op && t.raw.size() == 1 && t.raw[0] == c; }
static bool isLit(const Token& t) { return t.kind == Tok::String && t.constant; }
static long number(const Token& t) { return t.kind == Tok::Number ? strtol(t.raw.c_str(), nullptr, 0) : -1; }
static void charTo(std::string& o, long c) { putUtf8(o, (uint32_t)c); }

static std::string replaceAll(const std::string& s, const std::string& a, const std::string& b, bool ignoreCase) {
    if (a.empty()) return s;
    std::string hay = ignoreCase ? lower(s) : s, needle = ignoreCase ? lower(a) : a, o;
    for (size_t p = 0;;) {
        size_t q = hay.find(needle, p);
        if (q == std::string::npos || o.size() > MAX_TEXT) return o + s.substr(p);
        o += s.substr(p, q - p) + b; p = q + a.size();
    }
}
static std::string formatArgs(const std::string& f, const std::vector<std::string>& a) {
    std::string o;
    for (size_t i = 0; i < f.size() && o.size() <= MAX_TEXT; i++) {
        size_t j = i + 1; size_t v = 0;
        while (f[i] == '{' && j < f.size() && digit(f[j]) && j < i + 5) v = v * 10 + size_t(f[j++] - '0');
        if (f[i] == '{' && j > i + 1 && j < f.size() && f[j] == '}' && v < a.size()) { o += a[v]; i = j; }
        else { if ((f[i] == '{' || f[i] == '}') && i + 1 < f.size() && f[i + 1] == f[i]) i++; o += f[i]; }
    }
    return o;
}
static bool hexEscapes(std::string& v) {     // '\x49\x45\x58'
    std::string o; int n = 0;
    for (size_t i = 0; i < v.size(); i++) {
        if (v[i] == '\\' && i + 3 < v.size() && (v[i + 1] == 'x' || v[i + 1] == 'X') && isxdigit((unsigned char)v[i + 2]) && isxdigit((unsigned char)v[i + 3])) {
            o += (char)strtol(v.substr(i + 2, 2).c_str(), nullptr, 16); i += 3; n++;
        } else o += v[i];
    }
    if (n < 4) return false;
    v = o; return true;
}

Simplified simplify(const std::string& text) {
    Simplified r;
    std::string src = text;
    int carets = 0;                          // cmd.exe escapes: p^o^w^e^r
    for (size_t i = 1; i + 1 < src.size(); i++) carets += src[i] == '^' && alpha(src[i - 1]) && alpha(src[i + 1]);
    if (carets >= 3) { src.erase(std::remove(src.begin(), src.end(), '^'), src.end()); r.obfuscated = true; }

    // t: tokens that matter; gap[i]: the spaces and comments before token i
    std::vector<Token> t; std::vector<std::string> gap; std::string g;
    for (auto& k : lex(src)) {
        if (k.kind == Tok::Space || k.kind == Tok::Comment) { g += k.raw; continue; }
        if (k.changed) r.obfuscated = true;
        if (isLit(k) && hexEscapes(k.value)) { k.changed = true; r.obfuscated = true; }
        t.push_back(std::move(k)); gap.push_back(std::move(g)); g.clear();
    }
    int joins = 0;
    size_t total = 0;
    bool again = true;
    for (int pass = 0; again && pass < 40 && total <= MAX_TEXT; pass++) {
        again = false; total = 0;
        std::vector<Token> o; std::vector<std::string> og;
        auto has = [&](size_t i) { return i < t.size(); };
        for (size_t i = 0; i < t.size();) {
            size_t used = 0; Token made{ Tok::Op, "", "" }; std::string lead = gap[i];
            const Token& a = t[i];
            std::string low = a.kind == Tok::Type || a.kind == Tok::Param ? lower(a.value) : "";
            bool strong = true;              // false: also common in normal scripts
            if (low == "[char]" && has(i + 1) && number(t[i + 1]) >= 0 && number(t[i + 1]) < 0x10000) {
                std::string v; charTo(v, number(t[i + 1])); made = literal(v); used = 2;
            } else if (a.kind == Tok::Number || (low == "[char[]]" && has(i + 1))) {
                // [char[]](73,69,88)   or   73,69,88 | % { [char]$_ }
                size_t j = i; std::string v; int n = 0; bool cast = a.kind == Tok::Type;
                if (cast) { j++; if (isOp(t[j], '@')) j++; }
                bool paren = has(j) && cast && isOp(t[j], '('); if (paren) j++;
                while (has(j) && number(t[j]) >= 0 && number(t[j]) < 0x10000) { charTo(v, number(t[j])); n++; j++; if (has(j) && isOp(t[j], ',')) j++; else break; }
                if (cast) { if (n && (!paren || (has(j) && isOp(t[j], ')')))) { made = literal(v, true); used = j + paren - i; } }
                else if (n >= 3) {
                    size_t k = j; int close = 0;
                    while (has(k) && isOp(t[k], ')') && close < 2) { k++; close++; }
                    if (has(k + 2) && isOp(t[k], '|') && (isOp(t[k + 1], '%') || lower(t[k + 1].value).rfind("foreach", 0) == 0) && isOp(t[k + 2], '{')) {
                        size_t m = k + 3; bool ch = false, simple = true;
                        for (; has(m) && !isOp(t[m], '}') && m < k + 12; m++) {
                            if (t[m].kind == Tok::Type && lower(t[m].value) == "[char]") ch = true;
                            if (t[m].kind == Tok::Param && lower(t[m].value).find("xor") != std::string::npos) simple = false;
                        }
                        // the closing brackets belong to brackets opened before the list
                        if (ch && simple && has(m) && isOp(t[m], '}') && (int)o.size() >= close) {
                            bool open = true; for (int q = 1; q <= close; q++) open = open && isOp(o[o.size() - q], '(');
                            if (open) { made = literal(v, true); used = m + 1 - i; while (close--) { o.pop_back(); lead = og.back(); og.pop_back(); } }
                        }
                    }
                }
                if (!used && !cast && n > 1) {       // copy a plain list of numbers in one go
                    for (; i < j; i++) { o.push_back(t[i]); og.push_back(gap[i]); }
                    continue;
                }
            } else if (low == "-join" && has(i + 1) && isLit(t[i + 1]) && t[i + 1].chars) {
                made = literal(t[i + 1].value); used = 2;
            } else if (isLit(a)) {
                std::string op = has(i + 1) ? lower(t[i + 1].value) : "";
                if (has(i + 2) && isOp(t[i + 1], '+') && isLit(t[i + 2])) {
                    std::string v = a.value; size_t j = i;
                    while (has(j + 2) && isOp(t[j + 1], '+') && isLit(t[j + 2]) && v.size() <= MAX_TEXT) { v += t[j + 2].value; j += 2; joins++; }
                    made = literal(v); used = j + 1 - i; strong = false;
                } else if (op == "-f" && has(i + 2) && isLit(t[i + 2]) && a.value.find('{') != std::string::npos) {
                    std::vector<std::string> args{ t[i + 2].value }; size_t j = i + 3;
                    while (has(j + 1) && isOp(t[j], ',') && isLit(t[j + 1])) { args.push_back(t[j + 1].value); j += 2; }
                    bool whole = !has(j) || !(isOp(t[j], '+') || isOp(t[j], ','));
                    if (whole) { made = literal(formatArgs(a.value, args)); used = j - i; strong = args.size() > 1; }
                } else if ((op == "-replace" || op == "-creplace" || op == "-ireplace") && has(i + 4) && isLit(t[i + 2]) && isOp(t[i + 3], ',') && isLit(t[i + 4]) &&
                           t[i + 2].value.find_first_of("\\^$.|?*+()[]{}") == std::string::npos) {
                    made = literal(replaceAll(a.value, t[i + 2].value, t[i + 4].value, op != "-creplace")); used = 5;
                } else if (has(i + 6) && isOp(t[i + 1], '.') && lower(t[i + 2].value) == "replace" && isOp(t[i + 3], '(') && isLit(t[i + 4]) && isOp(t[i + 5], ',') && isLit(t[i + 6]) && has(i + 7) && isOp(t[i + 7], ')')) {
                    made = literal(replaceAll(a.value, t[i + 4].value, t[i + 6].value, false)); used = 8;
                } else if (a.chars && op == "-join" && has(i + 2) && isLit(t[i + 2]) && t[i + 2].value.empty()) {
                    made = literal(a.value); used = 3;
                }
            } else if (low == "[string]" && has(i + 1) && isLit(t[i + 1]) && t[i + 1].chars) {
                made = literal(t[i + 1].value); used = 2;
            } else if (low == "[string]" && has(i + 7) && isOp(t[i + 1], ':') && isOp(t[i + 2], ':') && lower(t[i + 3].value) == "join" && isOp(t[i + 4], '(') &&
                       isLit(t[i + 5]) && t[i + 5].value.empty() && isOp(t[i + 6], ',') && isLit(t[i + 7]) && t[i + 7].chars && has(i + 8) && isOp(t[i + 8], ')')) {
                made = literal(t[i + 7].value); used = 9;
            } else if (isOp(a, '(') && has(i + 2) && isLit(t[i + 1]) && isOp(t[i + 2], ')') && (o.empty() ||
                       !(gap[i].empty() && (o.back().kind == Tok::Word || o.back().kind == Tok::Variable || isOp(o.back(), '$') || isOp(o.back(), '@'))))) {
                made = t[i + 1]; used = 3; strong = false;    // ('text') is just 'text', but not in name('text')
            }
            if (used) { again = true; if (strong) r.obfuscated = true; }
            else { made = a; used = 1; }
            total += made.kind == Tok::String ? made.value.size() : made.raw.size();
            o.push_back(std::move(made)); og.push_back(lead);
            i += used;
        }
        t.swap(o); gap.swap(og);
    }
    if (joins >= 3) r.obfuscated = true;
    for (size_t i = 0; i < t.size(); i++) {
        r.text += gap[i];
        if (t[i].kind == Tok::String && t[i].changed) {
            r.text += '\''; for (char c : t[i].value) { r.text += c; if (c == '\'') r.text += c; } r.text += '\'';
        } else r.text += t[i].changed ? t[i].value : t[i].raw;
    }
    r.text += g;
    return r;
}

// ------------------------------------------------------------ payloads
static bool payload(const std::string& bytes, bool deflated, Layer& l) {
    std::string b = bytes, how = "Base64";
    auto u = [&](size_t i) { return i < b.size() ? (unsigned char)b[i] : 0; };
    if (u(0) == 0x1F && u(1) == 0x8B && u(2) == 8 && b.size() > 18) {
        size_t p = 10; int f = u(3);
        if (f & 4) p += 2 + u(10) + u(11) * 256;
        for (int bit : { 8, 16 }) if (f & bit) { while (p < b.size() && b[p]) p++; p++; }
        if (f & 2) p += 2;
        std::string o;
        if (p >= b.size() || !inflate(b, p, o)) return false;
        b = o; how += " + GZip";
    } else if (deflated || (u(0) == 0x78 && (u(1) == 0x01 || u(1) == 0x9C || u(1) == 0xDA))) {
        std::string o;
        if (inflate(b, u(0) == 0x78 && (u(0) * 256 + u(1)) % 31 == 0 ? 2 : 0, o) && !o.empty()) { b = o; how += " + Deflate"; }
    }
    if (u(0) == 'M' && u(1) == 'Z' && b.size() > 128) {
        size_t pe = u(0x3C) | u(0x3D) << 8 | (size_t)u(0x3E) << 16 | (size_t)u(0x3F) << 24;
        if (pe + 4 < b.size() && b.compare(pe, 2, "PE") == 0) { l = { how + " - Windows program", "[A Windows program (EXE or DLL), " + std::to_string(b.size()) + " bytes]" }; return true; }
    }
    bool wide = looksUtf16(b) || u(0) == 0xFF;
    std::string s = toUtf8(b);
    if (!printable(s)) return false;
    l = { how + (wide ? " (UTF-16)" : ""), s };
    return true;
}
static bool b64char(char c) { return alpha(c) ? (unsigned char)c < 0x80 && c != '_' : digit(c) || c == '+' || c == '/' || c == '='; }
static void decodeInto(const std::string& text, int depth, size_t& budget, std::vector<Layer>& out) {
    if (depth > 8 || out.size() >= 40 || text.size() > budget) return;
    budget -= text.size();
    Simplified s = simplify(text);
    if (s.obfuscated && s.text != text) out.push_back({ "Simplified", s.text });
    const std::string& t = s.text;
    std::string low = lower(t);
    bool deflated = low.find("deflatestream") != std::string::npos;
    auto found = [&](const std::string& code) {
        Layer l;
        if (out.size() >= 40 || !payload(base64(code), deflated, l) || l.text == text) return false;
        out.push_back(l);
        decodeInto(l.text, depth + 1, budget, out);
        return true;
    };
    // -EncodedCommand and every short form of it (-e, -en, -enc, -ec ...)
    static const std::string full = "encodedcommand";
    for (size_t i = 0; i < t.size(); i++) {
        size_t d = t[i] == '/' ? 1 : dash(t, i);
        if (!d || (i && !space(t[i - 1]) && !strchr("'\",", t[i - 1]))) continue;
        size_t e = i + d; while (e < t.size() && alpha(t[e])) e++;
        std::string name = low.substr(i + d, e - i - d);
        if (name.empty() || (full.compare(0, name.size(), name) != 0 && name != "ec")) continue;
        while (e < t.size() && (space(t[e]) || t[e] == '\'' || t[e] == '"' || t[e] == ':')) e++;
        size_t z = e; while (z < t.size() && b64char(t[z])) z++;
        if (z - e >= 8 && looksUtf16(base64(t.substr(e, z - e))) && found(t.substr(e, z - e))) i = z - 1;
    }
    for (auto& k : lex(t))
        if (isLit(k) && k.value.size() >= 16) {
            bool all = true; for (char c : k.value) if (!b64char(c) && !space(c)) { all = false; break; }
            // a long word is base64 as well; only believe short ones next to FromBase64String
            if (all && (k.value.size() >= 40 || low.find("frombase64string") != std::string::npos)) found(k.value);
            else if (!all && k.value.size() >= 30 && lower(k.value).find("powershell") != std::string::npos) decodeInto(k.value, depth + 1, budget, out);
        }
}
std::vector<Layer> decodeAll(const std::string& text) {
    std::vector<Layer> out; size_t budget = MAX_TEXT;
    decodeInto(text, 0, budget, out);
    return out;
}

}
