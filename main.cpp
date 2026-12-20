// Mini SIEM: Security Event Log Analyser and Incident Correlator
#include <iostream>
#include <fstream>
#include <sstream>
#include <vector>
#include <string>
#include <map>
#include <set>
#include <algorithm>
#include <iomanip>
#include <cctype>
#include <limits>

#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
static void sleepMs(int ms) { Sleep(ms); }
#else
#include <unistd.h>
static void sleepMs(int ms) { usleep(ms * 1000); }
#endif

using namespace std;

// ---------- Data model ----------

struct Event {
    int lineNo = 0;
    string timeStr;
    int timeSec = 0;
    long long absTimeSec = 0; // monotonic seconds across midnight rollovers
    string ip;
    string user;              // "-" if none
    string type;              // LOGIN_FAIL, LOGIN_OK, CONN, PRIV_ESC
    string detail;            // raw text (port number, or "0")
};

struct Rule {
    string name;
    int p1 = 0; // n (or a for OFF_HOURS)
    int p2 = 0; // w (or b for OFF_HOURS)
    string severity; // LOW/MEDIUM/HIGH/CRITICAL
};

struct Alert {
    string severity;
    int timeSec = 0;
    string timeStr;
    string ruleName;
    string ip;
    string user;
    string reason;
};

struct RuleState {
    map<string, long long> lastFiredIdx;    // per IP: last event index that fired this rule
    map<string, long long> lastOffHoursSec; // per ip+user: last absTimeSec OFF_HOURS fired
};

// ---------- Globals ----------

vector<Event> g_events;
vector<Rule> g_rules;
vector<Alert> g_alerts;
vector<string> g_blocklist; // kept sorted
vector<RuleState> g_ruleState;

string g_rulesFilename;
bool g_eventsLoaded = false;
bool g_rulesLoaded = false;
bool g_detectionRun = false;
bool g_live = false; // true while live monitor is running (alerts print immediately)

// ---------- Helpers ----------

static string trim(const string &s) {
    size_t start = 0;
    while (start < s.size() && isspace((unsigned char)s[start])) start++;
    size_t end = s.size();
    while (end > start && isspace((unsigned char)s[end - 1])) end--;
    return s.substr(start, end - start);
}

static vector<string> splitCSV(const string &line) {
    vector<string> out;
    string cur;
    for (char c : line) {
        if (c == ',') { out.push_back(cur); cur.clear(); }
        else cur += c;
    }
    out.push_back(cur);
    return out;
}

static bool isAllDigits(const string &s) {
    if (s.empty()) return false;
    for (char c : s) if (!isdigit((unsigned char)c)) return false;
    return true;
}

// Returns -1 if the time string is not valid HH:MM:SS
static int timeToSeconds(const string &t) {
    if (t.size() != 8 || t[2] != ':' || t[5] != ':') return -1;
    string hh = t.substr(0, 2), mm = t.substr(3, 2), ss = t.substr(6, 2);
    if (!isAllDigits(hh) || !isAllDigits(mm) || !isAllDigits(ss)) return -1;
    int h = stoi(hh), m = stoi(mm), s = stoi(ss);
    if (h > 23 || m > 59 || s > 59) return -1;
    return h * 3600 + m * 60 + s;
}

static const vector<string> VALID_EVENT_TYPES = {"LOGIN_FAIL", "LOGIN_OK", "CONN", "PRIV_ESC"};

static bool isValidEventType(const string &t) {
    for (auto &v : VALID_EVENT_TYPES) if (v == t) return true;
    return false;
}

static int severityRank(const string &sev) {
    if (sev == "CRITICAL") return 4;
    if (sev == "HIGH") return 3;
    if (sev == "MEDIUM") return 2;
    if (sev == "LOW") return 1;
    return 0;
}

static int severityScore(const string &sev) {
    if (sev == "CRITICAL") return 10;
    if (sev == "HIGH") return 5;
    if (sev == "MEDIUM") return 3;
    if (sev == "LOW") return 1;
    return 0;
}

// Parses one CSV event line. Returns false if the line is invalid.
static bool parseEventLine(const string &rawLine, int lineNo, Event &e) {
    string line = trim(rawLine);
    vector<string> fields = splitCSV(line);
    if (fields.size() != 5) return false;
    for (auto &fld : fields) fld = trim(fld);
    int t = timeToSeconds(fields[0]);
    if (t < 0 || fields[1].empty() || fields[2].empty() || !isValidEventType(fields[3]) || fields[4].empty()) {
        return false;
    }
    e.lineNo = lineNo;
    e.timeStr = fields[0];
    e.timeSec = t;
    e.absTimeSec = t;
    e.ip = fields[1];
    e.user = fields[2];
    e.type = fields[3];
    e.detail = fields[4];
    return true;
}

// Assigns monotonic absTimeSec so midnight rollovers (23:59 -> 00:00) stay continuous
// while multi-day logs do not falsely match across 24h boundaries.
static void assignAbsTime(Event &e, long long &dayOffset, int &prevTimeSec) {
    if (prevTimeSec != -1 && e.timeSec + 3600 < prevTimeSec) {
        dayOffset += 86400;
    }
    e.absTimeSec = dayOffset + e.timeSec;
    prevTimeSec = e.timeSec;
}

static bool parseRulesStream(istream &in, vector<Rule> &outRules, int &rejected, bool verbose) {
    outRules.clear();
    rejected = 0;

    static const vector<string> VALID_RULE_NAMES = {"BRUTE_FORCE", "TAKEOVER", "PORT_SCAN", "OFF_HOURS"};
    static const vector<string> VALID_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"};

    string line;
    int lineNo = 0;
    while (getline(in, line)) {
        lineNo++;
        string cleaned = trim(line);
        if (cleaned.empty() || cleaned[0] == '#') continue;

        istringstream iss(cleaned);
        string name, p1s, p2s, sev, extra;
        if (!(iss >> name >> p1s >> p2s >> sev) || (iss >> extra)) {
            if (verbose) cout << "Rejected rule at line " << lineNo << ": malformed\n";
            rejected++;
            continue;
        }

        bool nameOk = false;
        for (auto &v : VALID_RULE_NAMES) if (v == name) nameOk = true;
        if (!nameOk) {
            if (verbose) cout << "Rejected rule at line " << lineNo << ": unknown rule name \"" << name << "\"\n";
            rejected++;
            continue;
        }

        if (!isAllDigits(p1s) || !isAllDigits(p2s)) {
            if (verbose) cout << "Rejected rule at line " << lineNo << ": bad numbers\n";
            rejected++;
            continue;
        }

        int p1 = stoi(p1s);
        int p2 = stoi(p2s);
        if (name == "OFF_HOURS") {
            if (p1 < 0 || p1 > 23 || p2 < 0 || p2 > 24 || p1 == p2) {
                if (verbose) cout << "Rejected rule at line " << lineNo << ": invalid OFF_HOURS range\n";
                rejected++;
                continue;
            }
        } else {
            if (p1 < 1 || p2 < 0) {
                if (verbose) cout << "Rejected rule at line " << lineNo << ": threshold must be >= 1\n";
                rejected++;
                continue;
            }
        }

        bool sevOk = false;
        for (auto &v : VALID_SEVERITIES) if (v == sev) sevOk = true;
        if (!sevOk) {
            if (verbose) cout << "Rejected rule at line " << lineNo << ": unknown severity \"" << sev << "\"\n";
            rejected++;
            continue;
        }

        Rule r;
        r.name = name;
        r.p1 = p1;
        r.p2 = p2;
        r.severity = sev;
        outRules.push_back(r);
    }
    return true;
}

// ---------- Option 1: Load events ----------

void loadEvents() {
    string filename;
    cout << "Enter events file name: ";
    cin >> filename;

    ifstream f(filename);
    if (!f.is_open()) {
        cout << "Could not open file: " << filename << "\n";
        return;
    }

    g_events.clear();
    vector<int> skippedLines;
    string line;
    int lineNo = 0;
    long long dayOffset = 0;
    int prevTimeSec = -1;

    while (getline(f, line)) {
        lineNo++;
        string cleaned = trim(line);
        if (cleaned.empty()) continue;

        Event e;
        if (!parseEventLine(cleaned, lineNo, e)) {
            skippedLines.push_back(lineNo);
            continue;
        }
        assignAbsTime(e, dayOffset, prevTimeSec);
        g_events.push_back(e);
    }

    g_eventsLoaded = true;
    g_detectionRun = false;

    cout << "Loaded " << g_events.size() << " events (" << skippedLines.size() << " skipped)";
    if (!skippedLines.empty()) {
        cout << " at line(s): ";
        for (size_t i = 0; i < skippedLines.size(); i++) {
            cout << skippedLines[i];
            if (i + 1 < skippedLines.size()) cout << ", ";
        }
    }
    cout << "\n";
}

// ---------- Option 2: Load rules ----------

void loadRules() {
    string filename;
    cout << "Enter rules file name: ";
    cin >> filename;

    ifstream f(filename);
    if (!f.is_open()) {
        cout << "Could not open file: " << filename << "\n";
        return;
    }

    int rejected = 0;
    parseRulesStream(f, g_rules, rejected, true);

    g_rulesFilename = filename;
    g_rulesLoaded = true;
    g_detectionRun = false;
    cout << "Loaded " << g_rules.size() << " rules (" << rejected << " rejected).\n";
}

// ---------- Detection core (shared by batch and live mode) ----------

static void addAlert(const Rule &rule, const Event &cur, const string &reason) {
    Alert a;
    a.severity = rule.severity;
    a.timeSec = cur.timeSec;
    a.timeStr = cur.timeStr;
    a.ruleName = rule.name;
    a.ip = cur.ip;
    a.user = cur.user;
    a.reason = reason;
    g_alerts.push_back(a);
    if (g_live) {
        cout << "\n*** ALERT [" << a.severity << "] " << a.timeStr << " " << a.ruleName << " "
             << a.ip << " " << a.user << "\n    reason: " << a.reason << endl << endl;
    }
}

// Checks ONE rule against ONE event (g_events[i]) using only events up to and including i.
static void checkRule(size_t ri, size_t i) {
    const Rule &rule = g_rules[ri];
    RuleState &st = g_ruleState[ri];
    const Event &cur = g_events[i];

    if (rule.name == "BRUTE_FORCE") {
        int n = rule.p1, w = rule.p2;
        if (cur.type != "LOGIN_FAIL") return;
        long long minIdx = -1;
        auto it = st.lastFiredIdx.find(cur.ip);
        if (it != st.lastFiredIdx.end()) minIdx = it->second;

        int count = 0;
        for (long long j = (long long)i; j > minIdx; j--) {
            const Event &e = g_events[(size_t)j];
            long long diff = cur.absTimeSec - e.absTimeSec;
            if (diff > (long long)w + 60) break;
            if (e.ip == cur.ip && e.type == "LOGIN_FAIL" && diff >= -5 && diff <= w) {
                count++;
            }
        }
        if (count >= n) {
            ostringstream r;
            r << count << " failed logins within " << w << " s";
            addAlert(rule, cur, r.str());
            st.lastFiredIdx[cur.ip] = (long long)i;
        }
    }
    else if (rule.name == "TAKEOVER") {
        int n = rule.p1, w = rule.p2;
        if (cur.type != "LOGIN_OK") return;

        int count = 0;
        for (long long j = (long long)i - 1; j >= 0; j--) {
            const Event &e = g_events[(size_t)j];
            long long diff = cur.absTimeSec - e.absTimeSec;
            if (diff > (long long)w + 60) break;
            if (e.ip != cur.ip) continue;
            // A previous LOGIN_OK ends the prior login failure streak
            if (e.type == "LOGIN_OK") break;
            if (e.type == "LOGIN_FAIL" && diff >= 0 && diff <= w) {
                count++;
            }
        }
        if (count >= n) {
            ostringstream r;
            r << count << " failed logins within " << w << " s then a successful login";
            addAlert(rule, cur, r.str());
        }
    }
    else if (rule.name == "PORT_SCAN") {
        int n = rule.p1, w = rule.p2;
        if (cur.type != "CONN") return;
        long long minIdx = -1;
        auto it = st.lastFiredIdx.find(cur.ip);
        if (it != st.lastFiredIdx.end()) minIdx = it->second;

        set<string> ports;
        for (long long j = (long long)i; j > minIdx; j--) {
            const Event &e = g_events[(size_t)j];
            long long diff = cur.absTimeSec - e.absTimeSec;
            if (diff > (long long)w + 60) break;
            if (e.ip == cur.ip && e.type == "CONN" && diff >= -5 && diff <= w) {
                ports.insert(e.detail);
            }
        }
        if ((int)ports.size() >= n) {
            ostringstream r;
            r << "connected to " << ports.size() << " distinct ports within " << w << " s";
            addAlert(rule, cur, r.str());
            st.lastFiredIdx[cur.ip] = (long long)i;
        }
    }
    else if (rule.name == "OFF_HOURS") {
        int a_ = rule.p1, b_ = rule.p2;
        if (cur.type != "LOGIN_OK") return;
        int hour = cur.timeSec / 3600;
        bool inWindow = (a_ < b_) ? (hour >= a_ && hour < b_) : (hour >= a_ || hour < b_);
        if (!inWindow) return;

        string key = cur.ip + "\n" + cur.user;
        auto it = st.lastOffHoursSec.find(key);
        if (it != st.lastOffHoursSec.end() && cur.absTimeSec - it->second < 60) {
            return;
        }
        st.lastOffHoursSec[key] = cur.absTimeSec;
        ostringstream r;
        r << "login at hour " << hour << ", within off-hours window " << a_ << "-" << b_;
        addAlert(rule, cur, r.str());
    }
}

static void sortAlerts() {
    // Sort alerts: highest severity first, then by time. Insertion sort.
    for (size_t i = 1; i < g_alerts.size(); i++) {
        Alert key = g_alerts[i];
        int keyRank = severityRank(key.severity);
        long long j = (long long)i - 1;
        while (j >= 0) {
            int jRank = severityRank(g_alerts[j].severity);
            bool shouldMoveRight;
            if (jRank != keyRank) shouldMoveRight = jRank < keyRank;
            else shouldMoveRight = g_alerts[j].timeSec > key.timeSec;
            if (!shouldMoveRight) break;
            g_alerts[j + 1] = g_alerts[j];
            j--;
        }
        g_alerts[j + 1] = key;
    }
}

// ---------- Option 3: Run detection ----------

void runDetection() {
    if (!g_eventsLoaded || !g_rulesLoaded) {
        cout << "Load events and rules first.\n";
        return;
    }

    g_alerts.clear();
    g_ruleState.assign(g_rules.size(), RuleState());

    for (size_t ri = 0; ri < g_rules.size(); ri++)
        for (size_t i = 0; i < g_events.size(); i++)
            checkRule(ri, i);

    sortAlerts();
    g_detectionRun = true;
    cout << "Detection complete. " << g_alerts.size() << " alert(s) raised.\n";
}

// ---------- Option 4: Show alerts ----------

void showAlerts() {
    if (!g_detectionRun) {
        cout << "Run detection first.\n";
        return;
    }
    if (g_alerts.empty()) {
        cout << "No alerts.\n";
        return;
    }
    for (const Alert &a : g_alerts) {
        cout << "[" << a.severity << "] " << a.timeStr << " " << a.ruleName << " "
             << a.ip << " " << a.user << "\n";
        cout << "    reason: " << a.reason << "\n";
    }
}

// ---------- Option 5: Search events ----------

void searchEvents() {
    if (!g_eventsLoaded) {
        cout << "Load events first.\n";
        return;
    }
    string key;
    cout << "Enter IP or user to search: ";
    cin >> key;

    int found = 0;
    for (const Event &e : g_events) {
        if (e.ip == key || e.user == key) {
            cout << e.timeStr << "," << e.ip << "," << e.user << "," << e.type << "," << e.detail << "\n";
            found++;
        }
    }
    cout << found << " event(s) found.\n";
}

// ---------- Option 6: Risk scores and blocklist ----------

struct RiskRow {
    string ip;
    int alertCount;
    int score;
    bool blocked;
};

vector<RiskRow> buildRiskTable() {
    map<string, int> alertCount;
    map<string, int> score;
    // preserve first-seen order of IPs that have alerts
    vector<string> order;

    for (const Alert &a : g_alerts) {
        if (alertCount.find(a.ip) == alertCount.end()) {
            order.push_back(a.ip);
        }
        alertCount[a.ip]++;
        score[a.ip] += severityScore(a.severity);
    }

    vector<RiskRow> rows;
    for (const string &ip : order) {
        RiskRow row;
        row.ip = ip;
        row.alertCount = alertCount[ip];
        row.score = score[ip];
        row.blocked = row.score >= 10;
        rows.push_back(row);
    }
    return rows;
}

// Binary search over the sorted blocklist. Returns true if ip is present.
bool blocklistContains(const string &ip) {
    int lo = 0, hi = (int)g_blocklist.size() - 1;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        if (g_blocklist[mid] == ip) return true;
        if (g_blocklist[mid] < ip) lo = mid + 1;
        else hi = mid - 1;
    }
    return false;
}

void insertSortedUnique(vector<string> &v, const string &ip) {
    if (binary_search(v.begin(), v.end(), ip)) return;
    v.insert(upper_bound(v.begin(), v.end(), ip), ip);
}

// Rebuilds g_blocklist from current alerts and writes blocklist.txt.
static vector<RiskRow> updateBlocklist() {
    vector<RiskRow> rows = buildRiskTable();
    g_blocklist.clear();
    for (const RiskRow &row : rows) {
        if (row.blocked) insertSortedUnique(g_blocklist, row.ip);
    }
    ofstream out("blocklist.txt");
    for (const string &ip : g_blocklist) out << ip << "\n";
    return rows;
}

void riskAndBlocklist() {
    if (!g_detectionRun) {
        cout << "Run detection first.\n";
        return;
    }

    vector<RiskRow> rows = updateBlocklist();

    cout << left << setw(18) << "IP" << setw(8) << "ALERTS" << setw(8) << "SCORE" << "STATUS\n";
    for (const RiskRow &row : rows) {
        cout << left << setw(18) << row.ip << setw(8) << row.alertCount << setw(8) << row.score
             << (row.blocked ? "BLOCKED" : "monitored") << "\n";
    }
    cout << "Saved blocklist.txt (" << g_blocklist.size() << " IP(s)), verified via binary search.\n";

    // sanity self-check using the binary search helper
    for (const string &ip : g_blocklist) {
        if (!blocklistContains(ip)) {
            cout << "WARNING: binary search failed to find " << ip << " in blocklist\n";
        }
    }
}

// ---------- Option 7: Activity heatmap ----------

void heatmap() {
    if (!g_eventsLoaded) {
        cout << "Load events first.\n";
        return;
    }

    static const vector<string> TYPES = {"LOGIN_FAIL", "LOGIN_OK", "CONN", "PRIV_ESC"};
    int counts[4][6] = {{0}};

    for (const Event &e : g_events) {
        int row = -1;
        for (int i = 0; i < 4; i++) if (TYPES[i] == e.type) row = i;
        if (row < 0) continue;
        int hour = e.timeSec / 3600;
        int col = hour / 4;
        if (col > 5) col = 5;
        counts[row][col]++;
    }

    static const vector<string> HEADERS = {"00-03", "04-07", "08-11", "12-15", "16-19", "20-23"};

    cout << left << setw(12) << " ";
    for (auto &h : HEADERS) cout << setw(7) << h;
    cout << "\n";

    for (int i = 0; i < 4; i++) {
        cout << left << setw(12) << TYPES[i];
        for (int c = 0; c < 6; c++) cout << setw(7) << counts[i][c];
        cout << "\n";
    }
}

// ---------- Option 8: Export report ----------

static bool writeIncidentReport() {
    ofstream out("incident_report.txt");
    if (!out.is_open()) return false;

    out << "===== MINI SIEM INCIDENT REPORT =====\n\n";

    out << "-- Summary --\n";
    out << "Events loaded: " << g_events.size() << "\n";
    out << "Rules loaded: " << g_rules.size() << "\n";
    out << "Alerts raised: " << g_alerts.size() << "\n\n";

    out << "-- Alerts --\n";
    for (const Alert &a : g_alerts) {
        out << "[" << a.severity << "] " << a.timeStr << " " << a.ruleName << " "
            << a.ip << " " << a.user << " (" << a.reason << ")\n";
    }
    out << "\n";

    vector<RiskRow> rows = buildRiskTable();
    out << "-- Risk table --\n";
    out << left << setw(18) << "IP" << setw(8) << "ALERTS" << setw(8) << "SCORE" << "STATUS\n";
    for (const RiskRow &row : rows) {
        out << left << setw(18) << row.ip << setw(8) << row.alertCount << setw(8) << row.score
            << (row.blocked ? "BLOCKED" : "monitored") << "\n";
    }
    out << "\n";

    out << "-- Blocklist --\n";
    for (const string &ip : g_blocklist) out << ip << "\n";

    out.close();
    return true;
}

void exportReport() {
    if (!g_detectionRun) {
        cout << "Run detection first.\n";
        return;
    }
    writeIncidentReport();
    cout << "Report written to incident_report.txt\n";
}

// ---------- Option 10: Live monitor ----------
// Follows a growing CSV file (written by collector.py / receiver.py), runs every rule on each
// new event as it arrives, prints alerts immediately and keeps blocklist.txt & incident_report.txt current.

static bool readFileText(const string &path, string &out) {
    ifstream f(path, ios::binary);
    if (!f.is_open()) return false;
    ostringstream ss;
    ss << f.rdbuf();
    out = ss.str();
    return true;
}

void liveMonitor() {
    if (!g_rulesLoaded) {
        cout << "Load rules first (option 2).\n";
        return;
    }
    string filename;
    cout << "Enter live events file (e.g. live_events.csv): ";
    cin >> filename;

    {
        ifstream probe(filename);
        if (!probe.is_open()) {
            cout << "Could not open file: " << filename << " (start collector.py first)\n";
            return;
        }
    }

    g_events.clear();
    g_alerts.clear();
    g_blocklist.clear();
    g_ruleState.assign(g_rules.size(), RuleState());
    g_eventsLoaded = true;
    g_detectionRun = true;
    g_live = true;

    string lastRulesText;
    if (!g_rulesFilename.empty()) readFileText(g_rulesFilename, lastRulesText);

    cout << "Live monitoring " << filename << " ... press Ctrl+C to stop.\n";
    streamoff offset = 0;
    int lineNo = 0;
    long long dayOffset = 0;
    int prevTimeSec = -1;

    // Ensure initial files reflect clean live state
    updateBlocklist();
    writeIncidentReport();

    while (true) {
        // Reload rules if rules file was edited from Rules Studio while live monitoring
        if (!g_rulesFilename.empty()) {
            string curRulesText;
            if (readFileText(g_rulesFilename, curRulesText) && curRulesText != lastRulesText) {
                istringstream rss(curRulesText);
                vector<Rule> updated;
                int rej = 0;
                parseRulesStream(rss, updated, rej, false);
                g_rules = updated;
                lastRulesText = curRulesText;
                g_alerts.clear();
                g_ruleState.assign(g_rules.size(), RuleState());
                bool savedLive = g_live;
                g_live = false;
                for (size_t ri = 0; ri < g_rules.size(); ri++)
                    for (size_t i = 0; i < g_events.size(); i++)
                        checkRule(ri, i);
                sortAlerts();
                g_live = savedLive;
                updateBlocklist();
                writeIncidentReport();
                cout << "Reloaded " << g_rules.size() << " rule(s) from " << g_rulesFilename
                     << " (" << g_alerts.size() << " alert(s))." << endl;
            }
        }

        ifstream f(filename, ios::binary | ios::ate);
        if (!f.is_open()) {
            sleepMs(1000);
            continue;
        }
        streamoff fileSize = f.tellg();
        if (fileSize < 0) fileSize = 0;

        if (fileSize < offset) {
            // File was truncated/cleaned (e.g. start_live.bat clean)
            offset = 0;
            lineNo = 0;
            dayOffset = 0;
            prevTimeSec = -1;
            g_events.clear();
            g_alerts.clear();
            g_blocklist.clear();
            g_ruleState.assign(g_rules.size(), RuleState());
            updateBlocklist();
            writeIncidentReport();
            cout << "Live file reset detected; cleared state." << endl;
        }

        if (fileSize > offset) {
            f.seekg(offset);
            string buf((size_t)(fileSize - offset), '\0');
            f.read(&buf[0], fileSize - offset);
            size_t lastNl = buf.rfind('\n');
            if (lastNl != string::npos) {
                string chunk = buf.substr(0, lastNl + 1);
                offset += (streamoff)(lastNl + 1);

                istringstream lines(chunk);
                string line;
                bool anyAlertChange = false;
                while (getline(lines, line)) {
                    lineNo++;
                    string cleaned = trim(line);
                    if (cleaned.empty()) continue;

                    Event e;
                    if (!parseEventLine(cleaned, lineNo, e)) continue;
                    assignAbsTime(e, dayOffset, prevTimeSec);
                    g_events.push_back(e);
                    cout << "  event: " << cleaned << endl;

                    size_t before = g_alerts.size();
                    for (size_t ri = 0; ri < g_rules.size(); ri++) checkRule(ri, g_events.size() - 1);
                    if (g_alerts.size() != before) anyAlertChange = true;
                }
                if (anyAlertChange) {
                    size_t oldBlocked = g_blocklist.size();
                    updateBlocklist();
                    writeIncidentReport();
                    if (g_blocklist.size() != oldBlocked)
                        cout << "    blocklist.txt updated (" << g_blocklist.size() << " IP(s) blocked)" << endl;
                }
            }
        }

        sleepMs(1000);
    }
}

// ---------- Menu ----------

void printMenu() {
    cout << "\n=== MINI SIEM: SECURITY EVENT LOG ANALYSER ===\n\n";
    cout << "1. Load events\n";
    cout << "2. Load rules\n";
    cout << "3. Run detection\n";
    cout << "4. Show alerts\n";
    cout << "5. Search events\n";
    cout << "6. Risk scores and blocklist\n";
    cout << "7. Activity heatmap\n";
    cout << "8. Export report\n";
    cout << "9. Exit\n";
    cout << "10. Live monitor (real-time)\n\n";
    cout << "Enter choice (1-10): ";
}

int main() {
    int choice;
    while (true) {
        printMenu();
        if (!(cin >> choice)) {
            if (cin.eof()) break;
            cin.clear();
            cin.ignore(numeric_limits<streamsize>::max(), '\n');
            cout << "Invalid choice.\n";
            continue;
        }

        switch (choice) {
            case 1: loadEvents(); break;
            case 2: loadRules(); break;
            case 3: runDetection(); break;
            case 4: showAlerts(); break;
            case 5: searchEvents(); break;
            case 6: riskAndBlocklist(); break;
            case 7: heatmap(); break;
            case 8: exportReport(); break;
            case 9: cout << "Goodbye.\n"; return 0;
            case 10: liveMonitor(); break;
            default: cout << "Invalid choice.\n";
        }
    }
    return 0;
}
