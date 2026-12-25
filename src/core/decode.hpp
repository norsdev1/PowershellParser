// Reads PowerShell text without running it: tokens, simplifying obfuscated text, decoding hidden payloads.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace ps {

enum class Tok { Word, Param, Variable, String, Number, Type, Comment, Space, Op };
struct Token {
    Tok kind;
    std::string raw;
    std::string value;           // String: the text it stands for; Word: without backticks
    bool constant = false;       // String without variables or subexpressions
    bool chars = false;          // made from a list of character codes
    bool changed = false;        // value no longer matches raw
};
std::vector<Token> lex(const std::string& text);

struct Layer { std::string kind, text; };
struct Simplified { std::string text; bool obfuscated = false; };
Simplified simplify(const std::string& text);
std::vector<Layer> decodeAll(const std::string& text);   // every layer, outermost first

std::string base64(const std::string& s);                 // empty if s is not base64
bool inflate(const std::string& in, size_t pos, std::string& out, size_t limit = 8u << 20);   // raw deflate
std::string toUtf8(const std::string& bytes);             // UTF-16 with or without BOM, or UTF-8
std::string lower(std::string s);                         // ASCII only

}
