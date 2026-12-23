<<<<<<< HEAD
=======

>>>>>>> 0d1bf078366ae6f805791ce6d3cf5a2bcef1198d
#include <iostream>
#include <vector>
#include "detection.h"

using namespace std;

Event makeSSHEvent(
    const string &ip,
    const string &timestamp,
    const string &username)
{
    Event event;

    event.type = SSH;
    event.authResult = AUTH_FAILED;
    event.sourceIP = ip;
    event.username = username;
    event.timestamp = timestamp;

    event.rawLog =
        timestamp + " Failed password for " +
        username + " from " + ip;

    return event;
}

void runTest(
    const string &testName,
    const vector<Event> &events,
    int expectedAlerts)
{
    cout << "\n========== " << testName << " ==========\n";

    vector<Alert> alerts =
        detectSSHUsernameEnumeration(events);

    cout << "Input events: " << events.size() << endl;
    cout << "Expected alerts: " << expectedAlerts << endl;
    cout << "Actual alerts: " << alerts.size() << endl;

    for (int i = 0; i < (int)alerts.size(); i++)
    {
        cout << "Alert " << i + 1
             << ": IP = " << alerts[i].sourceIP
             << ", distinct usernames = "
             << alerts[i].eventCount
             << ", severity = " << alerts[i].severity
             << endl;
    }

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
    // TEST 1: Five distinct usernames from one IP.
    vector<Event> test1;

    test1.push_back(makeSSHEvent(
        "192.0.2.50", "Sep 19 02:00:00", "alice"));
    test1.push_back(makeSSHEvent(
        "192.0.2.50", "Sep 19 02:00:10", "bob"));
    test1.push_back(makeSSHEvent(
        "192.0.2.50", "Sep 19 02:00:20", "charlie"));
    test1.push_back(makeSSHEvent(
        "192.0.2.50", "Sep 19 02:00:30", "david"));
    test1.push_back(makeSSHEvent(
        "192.0.2.50", "Sep 19 02:00:40", "emma"));

    runTest("TEST 1: Five distinct usernames", test1, 1);

    // TEST 2: The same username is used five times.
    vector<Event> test2;

    test2.push_back(makeSSHEvent(
        "192.0.2.60", "Sep 19 02:00:00", "alice"));
    test2.push_back(makeSSHEvent(
        "192.0.2.60", "Sep 19 02:00:10", "alice"));
    test2.push_back(makeSSHEvent(
        "192.0.2.60", "Sep 19 02:00:20", "alice"));
    test2.push_back(makeSSHEvent(
        "192.0.2.60", "Sep 19 02:00:30", "alice"));
    test2.push_back(makeSSHEvent(
        "192.0.2.60", "Sep 19 02:00:40", "alice"));

    runTest("TEST 2: Repeated same username", test2, 0);

    // TEST 3: Only one event is inside the five-minute window.
    vector<Event> test3;

    test3.push_back(makeSSHEvent(
        "192.0.2.70", "Sep 19 01:00:00", "alice"));
    test3.push_back(makeSSHEvent(
        "192.0.2.70", "Sep 19 01:01:00", "bob"));
    test3.push_back(makeSSHEvent(
        "192.0.2.70", "Sep 19 01:02:00", "charlie"));
    test3.push_back(makeSSHEvent(
        "192.0.2.70", "Sep 19 01:03:00", "david"));
    test3.push_back(makeSSHEvent(
        "192.0.2.70", "Sep 19 01:10:00", "emma"));

    runTest("TEST 3: Outside time window", test3, 0);

    // TEST 4: Two IPs independently enumerate usernames.
    vector<Event> test4;

    test4.push_back(makeSSHEvent(
        "192.0.2.80", "Sep 19 02:00:00", "alice"));
    test4.push_back(makeSSHEvent(
        "192.0.2.80", "Sep 19 02:00:10", "bob"));
    test4.push_back(makeSSHEvent(
        "192.0.2.80", "Sep 19 02:00:20", "charlie"));
    test4.push_back(makeSSHEvent(
        "192.0.2.80", "Sep 19 02:00:30", "david"));
    test4.push_back(makeSSHEvent(
        "192.0.2.80", "Sep 19 02:00:40", "emma"));

    test4.push_back(makeSSHEvent(
        "192.0.2.90", "Sep 19 02:00:00", "frank"));
    test4.push_back(makeSSHEvent(
        "192.0.2.90", "Sep 19 02:00:10", "grace"));
    test4.push_back(makeSSHEvent(
        "192.0.2.90", "Sep 19 02:00:20", "henry"));
    test4.push_back(makeSSHEvent(
        "192.0.2.90", "Sep 19 02:00:30", "irene"));
    test4.push_back(makeSSHEvent(
        "192.0.2.90", "Sep 19 02:00:40", "jack"));

    runTest("TEST 4: Two different IPs", test4, 2);

    return 0;
<<<<<<< HEAD
}
=======
}
>>>>>>> 0d1bf078366ae6f805791ce6d3cf5a2bcef1198d
