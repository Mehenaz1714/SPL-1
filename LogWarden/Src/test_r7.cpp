
#include <iostream>
#include <vector>
#include <string>
#include "detection.h"

using namespace std;

Event makeSSHFailure(
    const string &ip,
    const string &timestamp,
    const string &username)
{
    Event event;

    event.type = SSH;
    event.authResult = AUTH_FAILED;
    event.sourceIP = ip;
    event.timestamp = timestamp;
    event.username = username;
    event.rawLog = timestamp + " " + ip +
                   " Failed password for " + username;

    return event;
}

Event makeWebEvent(
    const string &ip,
    const string &timestamp,
    const string &target,
    int status)
{
    Event event;

    event.type = WEB;
    event.sourceIP = ip;
    event.timestamp = timestamp;
    event.target = target;
    event.status = status;
    event.rawLog = timestamp + " " + ip +
                   " GET " + target + " " + to_string(status);

    return event;
}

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
    event.rawLog = timestamp + " " + ip +
                   " POST " + target + " " + to_string(size);

    return event;
}

void runTest(
    int testNumber,
    const string &description,
    int expected,
    const vector<Event> &events)
{
    vector<Alert> alerts = detectCrossLogCorrelation(events);

    cout << "\n========== TEST " << testNumber
         << ": " << description << " ==========\n";

    cout << "Expected R7 alerts: " << expected << '\n';
    cout << "Actual R7 alerts: " << alerts.size() << '\n';

    for (int i = 0; i < (int)alerts.size(); i++)
    {
        cout << "Alert " << i + 1
             << ": IP = " << alerts[i].sourceIP
             << ", severity = " << alerts[i].severity
             << ", evidence items = "
             << alerts[i].evidence.size()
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

    // TEST 1:
    // Five SSH failures followed by ten distinct web paths.
    // Both rules should trigger for the same IP.
    events.clear();

    for (int i = 0; i < 5; i++)
    {
        events.push_back(makeSSHFailure(
            "192.0.2.10",
            "Sep 19 01:40:" + string(i < 10 ? "0" : "") +
                to_string(i),
            "user" + to_string(i)));
    }

    for (int i = 0; i < 10; i++)
    {
        string second = (i < 10 ? "0" : "") + to_string(i);

        events.push_back(makeWebEvent(
            "192.0.2.10",
            "19/Sep/2026:01:42:" + second + " +0600",
            "/probe" + to_string(i),
            404));
    }

    runTest(
        1,
        "SSH and Web alerts from the same IP",
        1,
        events);

    // TEST 2:
    // SSH and Web events come from different IPs.
    events.clear();

    for (int i = 0; i < 5; i++)
    {
        events.push_back(makeSSHFailure(
            "192.0.2.20",
            "Sep 19 01:40:" + string(i < 10 ? "0" : "") +
                to_string(i),
            "user" + to_string(i)));
    }

    for (int i = 0; i < 10; i++)
    {
        string second = (i < 10 ? "0" : "") + to_string(i);

        events.push_back(makeWebEvent(
            "192.0.2.21",
            "19/Sep/2026:01:42:" + second + " +0600",
            "/probe" + to_string(i),
            404));
    }

    runTest(
        2,
        "Different IP addresses",
        0,
        events);

    // TEST 3:
    // SSH and Web alerts are more than five minutes apart.
    events.clear();

    for (int i = 0; i < 5; i++)
    {
        events.push_back(makeSSHFailure(
            "192.0.2.30",
            "Sep 19 01:40:" + string(i < 10 ? "0" : "") +
                to_string(i),
            "user" + to_string(i)));
    }

    for (int i = 0; i < 10; i++)
    {
        string second = (i < 10 ? "0" : "") + to_string(i);

        events.push_back(makeWebEvent(
            "192.0.2.30",
            "19/Sep/2026:01:50:" + second + " +0600",
            "/probe" + to_string(i),
            404));
    }

    runTest(
        3,
        "Alerts outside the five-minute window",
        0,
        events);

    // TEST 4:
    // Two SSH alerts but no Web or Outbound alert.
    events.clear();

    for (int i = 0; i < 5; i++)
    {
        events.push_back(makeSSHFailure(
            "192.0.2.40",
            "Sep 19 01:40:" + string(i < 10 ? "0" : "") +
                to_string(i),
            "user" + to_string(i)));
    }

    runTest(
        4,
        "Only one log category triggers",
        0,
        events);

    // TEST 5:
    // Repeated SSH and Web activity from the same IP.
    // Check whether duplicate R7 alerts are suppressed.
    events.clear();

    for (int i = 0; i < 5; i++)
    {
        events.push_back(makeSSHFailure(
            "192.0.2.50",
            "Sep 19 01:40:" + string(i < 10 ? "0" : "") +
                to_string(i),
            "user" + to_string(i)));
    }

    for (int i = 0; i < 10; i++)
    {
        string second = (i < 10 ? "0" : "") + to_string(i);

        events.push_back(makeWebEvent(
            "192.0.2.50",
            "19/Sep/2026:01:42:" + second + " +0600",
            "/probe" + to_string(i),
            404));
    }

    runTest(
        5,
        "Duplicate suppression with repeated cross-log activity",
        1,
        events);

    // TEST 6:
    // SSH, Web, and Outbound suspicious activity from the same IP.
    events.clear();

    for (int i = 0; i < 5; i++)
    {
        events.push_back(makeSSHFailure(
            "192.0.2.60",
            "Sep 19 01:40:" + string(i < 10 ? "0" : "") +
                to_string(i),
            "user" + to_string(i)));
    }

    for (int i = 0; i < 10; i++)
    {
        string second = (i < 10 ? "0" : "") + to_string(i);

        events.push_back(makeWebEvent(
            "192.0.2.60",
            "19/Sep/2026:01:42:" + second + " +0600",
            "/probe" + to_string(i),
            404));
    }

    events.push_back(makeOutboundEvent(
        "192.0.2.60",
        "19/Sep/2026:01:43:00 +0600",
        "collector.example",
        600000));

    runTest(
        6,
        "SSH, Web, and Outbound activity from the same IP",
        1,
        events);

    // TEST 7:
    // Repeated cross-log activity within the suppression period.
    events.clear();

    for (int i = 0; i < 5; i++)
    {
        events.push_back(makeSSHFailure(
            "192.0.2.70",
            "Sep 19 01:40:" + string(i < 10 ? "0" : "") +
                to_string(i),
            "user" + to_string(i)));
    }

    for (int i = 0; i < 10; i++)
    {
        string second = (i < 10 ? "0" : "") + to_string(i);

        events.push_back(makeWebEvent(
            "192.0.2.70",
            "19/Sep/2026:01:42:" + second + " +0600",
            "/probe" + to_string(i),
            404));
    }

    events.push_back(makeOutboundEvent(
        "192.0.2.70",
        "19/Sep/2026:01:43:00 +0600",
        "collector.example",
        600000));

    runTest(
        7,
        "Multiple cross-log correlations during suppression",
        1,
        events);

    // TEST 8:
    // A second correlation after the suppression period.
    // This test checks whether a later correlation can alert again.
    events.clear();

    for (int i = 0; i < 5; i++)
    {
        events.push_back(makeSSHFailure(
            "192.0.2.80",
            "Sep 19 01:40:" + string(i < 10 ? "0" : "") +
                to_string(i),
            "user" + to_string(i)));
    }

    for (int i = 0; i < 10; i++)
    {
        string second = (i < 10 ? "0" : "") + to_string(i);

        events.push_back(makeWebEvent(
            "192.0.2.80",
            "19/Sep/2026:01:42:" + second + " +0600",
            "/probe" + to_string(i),
            404));
    }

    // Later activity, more than five minutes after the first correlation.
    for (int i = 0; i < 5; i++)
    {
        events.push_back(makeSSHFailure(
            "192.0.2.80",
            "Sep 19 01:50:" + string(i < 10 ? "0" : "") +
                to_string(i),
            "lateruser" + to_string(i)));
    }

    for (int i = 0; i < 10; i++)
    {
        string second = (i < 10 ? "0" : "") + to_string(i);

        events.push_back(makeWebEvent(
            "192.0.2.80",
            "19/Sep/2026:01:52:" + second + " +0600",
            "/laterprobe" + to_string(i),
            404));
    }

    runTest(
        8,
        "New cross-log activity after the suppression period",
        2,
        events);

    return 0;
}
