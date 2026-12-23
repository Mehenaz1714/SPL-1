
#include <iostream>
#include <vector>
#include "detection.h"

using namespace std;

Event makeSSHEvent(
    const string &ip,
    const string &timestamp,
    AuthResult result)
{
    Event event;

    event.type = SSH;
    event.authResult = result;
    event.sourceIP = ip;
    event.username = "root";
    event.timestamp = timestamp;

    if (result == AUTH_FAILED)
    {
        event.rawLog =
            timestamp + " Failed password for root from " + ip;
    }
    else
    {
        event.rawLog =
            timestamp + " Accepted password for root from " + ip;
    }

    return event;
}

void runTest(
    const string &testName,
    const vector<Event> &events,
    int expectedAlerts)
{
    cout << "\n========== " << testName << " ==========\n";

    vector<Alert> alerts = detectSuccessfulLoginAfterFailures(events);

    cout << "Input events: " << events.size() << endl;
    cout << "Expected alerts: " << expectedAlerts << endl;
    cout << "Actual alerts: " << alerts.size() << endl;

    if ((int)alerts.size() == expectedAlerts)
    {
        cout << "TEST PASSED\n";
    }
    else
    {
        cout << "TEST FAILED\n";
    }
}

int main()
{
    // TEST 1: Same IP, five failures followed by success.
    vector<Event> test1;

    test1.push_back(makeSSHEvent("192.0.2.10", "Sep 19 01:00:00", AUTH_FAILED));
    test1.push_back(makeSSHEvent("192.0.2.10", "Sep 19 01:00:20", AUTH_FAILED));
    test1.push_back(makeSSHEvent("192.0.2.10", "Sep 19 01:00:40", AUTH_FAILED));
    test1.push_back(makeSSHEvent("192.0.2.10", "Sep 19 01:01:00", AUTH_FAILED));
    test1.push_back(makeSSHEvent("192.0.2.10", "Sep 19 01:01:20", AUTH_FAILED));
    test1.push_back(makeSSHEvent("192.0.2.10", "Sep 19 01:01:40", AUTH_SUCCESS));

    runTest("TEST 1: Same IP", test1, 1);

    // TEST 2: Failures and success come from different IPs.
    vector<Event> test2;

    test2.push_back(makeSSHEvent("192.0.2.10", "Sep 19 01:00:00", AUTH_FAILED));
    test2.push_back(makeSSHEvent("192.0.2.10", "Sep 19 01:00:20", AUTH_FAILED));
    test2.push_back(makeSSHEvent("192.0.2.10", "Sep 19 01:00:40", AUTH_FAILED));
    test2.push_back(makeSSHEvent("192.0.2.10", "Sep 19 01:01:00", AUTH_FAILED));
    test2.push_back(makeSSHEvent("192.0.2.10", "Sep 19 01:01:20", AUTH_FAILED));
    test2.push_back(makeSSHEvent("192.0.2.20", "Sep 19 01:01:40", AUTH_SUCCESS));

    runTest("TEST 2: Different IPs", test2, 0);

    // TEST 3: Only one failure is inside the five-minute window.
    vector<Event> test3;

    test3.push_back(makeSSHEvent("192.0.2.30", "Sep 19 00:50:00", AUTH_FAILED));
    test3.push_back(makeSSHEvent("192.0.2.30", "Sep 19 00:51:00", AUTH_FAILED));
    test3.push_back(makeSSHEvent("192.0.2.30", "Sep 19 00:52:00", AUTH_FAILED));
    test3.push_back(makeSSHEvent("192.0.2.30", "Sep 19 00:53:00", AUTH_FAILED));
    test3.push_back(makeSSHEvent("192.0.2.30", "Sep 19 00:59:00", AUTH_FAILED));
    test3.push_back(makeSSHEvent("192.0.2.30", "Sep 19 01:00:00", AUTH_SUCCESS));

    runTest("TEST 3: Outside time window", test3, 0);

    return 0;
}
