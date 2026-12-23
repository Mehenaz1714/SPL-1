#include <iostream>
#include <vector>
#include <string>
#include "detection.h"

using namespace std;

Event makeOutboundEvent(
    const string &ip,
    const string &timestamp,
    const string &target,
    long long size)
{
    Event event;

    event.type = OUTBOUND;
    event.sourceIP = ip;
    event.timestamp = timestamp;
    event.target = target;
    event.responseSize = size;

    event.rawLog = timestamp + " " + ip + " POST " + target + " 200 " + to_string(size);

    return event;
}

void printResult(
    int testNumber,
    const string &description,
    int expected,
    const vector<Alert> &alerts)
{
    cout << "\n========== TEST " << testNumber
         << ": " << description << " ==========\n";

    cout << "Expected alerts: " << expected << '\n';
    cout << "Actual alerts: " << alerts.size() << '\n';

    for (int i = 0; i < (int)alerts.size(); i++)
    {
        cout << "Alert " << i + 1
             << ": IP = " << alerts[i].sourceIP
             << ", severity = " << alerts[i].severity
             << ", reason = " << alerts[i].reason
             << '\n';
    }

    if ((int)alerts.size() == expected)
        cout << "TEST PASSED\n";
    else
        cout << "TEST FAILED\n";
}

int main()
{
    vector<Event> events;
    vector<Alert> alerts;

    // TEST 1: Large outbound transfer.
    events.clear();

    events.push_back(makeOutboundEvent(
        "192.0.2.10",
        "20/Sep/2026:02:06:12 +0600",
        "https://example.com/upload",
        600000));

    alerts = detectSuspiciousOutboundActivity(events);

    printResult(
        1,
        "Large outbound transfer",
        1,
        alerts);

    // TEST 2: Suspicious destination keyword.
    events.clear();

    events.push_back(makeOutboundEvent(
        "192.0.2.20",
        "20/Sep/2026:02:07:12 +0600",
        "https://collector.example/upload",
        1000));

    alerts = detectSuspiciousOutboundActivity(events);

    printResult(
        2,
        "Suspicious destination keyword",
        1,
        alerts);

    // TEST 3: Normal destination and small transfer.
    events.clear();

    events.push_back(makeOutboundEvent(
        "192.0.2.30",
        "20/Sep/2026:02:08:12 +0600",
        "https://example.com/home",
        1000));

    alerts = detectSuspiciousOutboundActivity(events);

    printResult(
        3,
        "Normal outbound activity",
        0,
        alerts);

    // TEST 4: Suspicious activity from two different IPs.
    events.clear();

    events.push_back(makeOutboundEvent(
        "192.0.2.40",
        "20/Sep/2026:02:10:00 +0600",
        "https://example.com/upload",
        700000));

    events.push_back(makeOutboundEvent(
        "192.0.2.50",
        "20/Sep/2026:02:10:30 +0600",
        "https://example.com/upload",
        800000));

    alerts = detectSuspiciousOutboundActivity(events);

    printResult(
        4,
        "Large transfers from two different IPs",
        2,
        alerts);

    return 0;
}