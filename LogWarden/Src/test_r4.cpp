#include <iostream>
#include <vector>
#include <string>
#include "detection.h"

using namespace std;

Event makeWebEvent(
    const string &ip,
    const string &timestamp,
    const string &path)
{
    Event event;

    event.type = WEB;
    event.sourceIP = ip;
    event.timestamp = timestamp;
    event.target = path;

    event.status = 200;

    event.rawLog =
        ip + " - - [" + timestamp + "] \"GET " +
        path + " HTTP/1.1\" 200";

    return event;
}

void runTest(
    const string &testName,
    const vector<Event> &events,
    int expectedAlerts)
{
    cout << "\n========== " << testName << " ==========\n";

    vector<Alert> alerts = detectWebResourceProbing(events);

    cout << "Input events: " << events.size() << endl;
    cout << "Expected alerts: " << expectedAlerts << endl;
    cout << "Actual alerts: " << alerts.size() << endl;

    for (int i = 0; i < (int)alerts.size(); i++)
    {
        cout << "Alert " << i + 1
             << ": IP = " << alerts[i].sourceIP
             << ", distinct paths = " << alerts[i].eventCount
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
    // TEST 1: Ten distinct paths within five minutes.
    vector<Event> test1;

    for (int i = 0; i < 10; i++)
    {
        string path = "/resource" + to_string(i);

        test1.push_back(makeWebEvent(
            "192.0.2.10",
            "16/Sep/2026:10:00:" +
                string(i < 10 ? "0" : "") + to_string(i) +
                " +0600",
            path));
    }

    runTest("TEST 1: Ten distinct paths", test1, 1);

    // TEST 2: Ten requests, but only one distinct path.
    vector<Event> test2;

    for (int i = 0; i < 10; i++)
    {
        string second = to_string(i * 5);

        if (second.length() == 1)
        {
            second = "0" + second;
        }

        test2.push_back(makeWebEvent(
            "192.0.2.20",
            "16/Sep/2026:10:00:" + second + " +0600",
            "/login"));
    }

    runTest("TEST 2: Repeated same path", test2, 0);

    // TEST 3: Ten distinct paths, but spread over ten minutes.
    vector<Event> test3;

    for (int i = 0; i < 10; i++)
    {
        int minute = i;

        string minuteText = to_string(minute);

        if (minuteText.length() == 1)
        {
            minuteText = "0" + minuteText;
        }

        test3.push_back(makeWebEvent(
            "192.0.2.30",
            "16/Sep/2026:10:" + minuteText + ":00 +0600",
            "/page" + to_string(i)));
    }

    runTest("TEST 3: Outside five-minute window", test3, 0);

    // TEST 4: Two IPs, each requesting ten distinct paths.
    vector<Event> test4;

    for (int i = 0; i < 10; i++)
    {
        string second = to_string(i * 5);

        if (second.length() == 1)
        {
            second = "0" + second;
        }

        test4.push_back(makeWebEvent(
            "192.0.2.40",
            "16/Sep/2026:11:00:" + second + " +0600",
            "/alpha" + to_string(i)));

        test4.push_back(makeWebEvent(
            "192.0.2.50",
            "16/Sep/2026:11:00:" + second + " +0600",
            "/beta" + to_string(i)));
    }

    runTest("TEST 4: Two different IPs", test4, 2);

    return 0;
}