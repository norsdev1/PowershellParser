// Turns history files, transcripts and event log records into one list of commands, and marks the suspicious ones.
#pragma once
#include "decode.hpp"
#include <map>
#include <utility>

namespace ps {

enum class Source { History, Script, Command, Start, Transcript, File };
enum Level { LOW = 1, MEDIUM = 2, HIGH = 3 };
struct Finding { int level; bool cleaning; std::string text; };   // cleaning: removes traces or stops recording

struct Record {
    Source source = Source::History;
    uint64_t time = 0, ended = 0;                // FILETIME, UTC; 0 = the source keeps no time
    uint64_t before = 0, logged = 0;             // history: when the file was last written; same text found in the event log
    uint64_t first = 0; int runs = 1;            // set by mergeRepeats: oldest run and number of runs
    int order = 0, line = 0;                     // order: place in its file, the only clue to time in a history file
    std::string text;
    std::string user, host, script, origin;      // host: how PowerShell was started; script: .ps1 path; origin: log or file it came from
    std::string engine, pid, blockId;
    int parts = 0, partsFound = 0;
    bool warned = false;                         // Windows itself logged the script as suspicious
    bool windows = false;                        // script that belongs to Windows PowerShell
    std::vector<Layer> layers;
    std::vector<Finding> findings;
    int level() const { int l = 0; for (auto& f : findings) l = f.level > l ? f.level : l; return l; }
    bool encoded() const { return !layers.empty(); }
};

struct Event {
    int id = 0, level = 0;
    uint64_t time = 0;
    std::string channel, computer, sid, pid;
    std::vector<std::pair<std::string, std::string>> data;   // name (may be empty), value
    std::string get(const char* name) const { for (auto& d : data) if (d.first == name) return d.second; return ""; }
};
Event parseEvent(const std::string& xml);

// Collects event records; script blocks arrive in parts and in any order.
class EventCollector {
public:
    void add(const Event& e);
    std::vector<Record> finish();
private:
    struct Block { Record r; std::map<int, std::string> parts; };
    std::map<std::string, Block> blocks_;
    std::map<std::string, Record> starts_;
    std::vector<Record> commands_;
};

std::vector<Record> parseHistory(const std::string& bytes, const std::string& file, const std::string& user, uint64_t written);
bool isTranscript(const std::string& bytes);
std::vector<Record> parseTranscript(const std::string& bytes, const std::string& file);
std::vector<Record> mergeRepeats(std::vector<Record> in);    // same command, user and source: one record. History keeps every line
void analyse(Record& r);                                     // fills layers and findings
std::string userFromPath(const std::string& path);           // C:\Users\<name>\...

}
