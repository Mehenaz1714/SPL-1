#include <iostream>
#include <vector>
#include <string>
#include "detection.h"

using namespace std;

Event makeHTTPEvent(
    const string &ip,
    const string &timestamp,
    int status)
{
    Event event;

    event.type = WEB;
    event.sourceIP = ip;
    event.timestamp = timestamp;
    event.status = status;
    event.target = "/resource";

    event.rawLog =
        ip + " - - [" + timestamp +
        "] \"GET /resource HTTP/1.1\" " +
        to_string(status);

    return event;
}

void runTest(
    const string &testName,
    const vector<Event> &events,
    int expectedAlerts)
{
    cout << "\n========== " << testName << " ==========\n";

    vector<Alert> alerts = detectRepeatedHTTPErrors(events);

    cout << "Input events: " << events.size() << endl;
    cout << "Expected alerts: " << expectedAlerts << endl;
    cout << "Actual alerts: " << alerts.size() << endl;

    for (int i = 0; i < (int)alerts.size(); i++)
    {
        cout << "Alert " << i + 1
             << ": IP = " << alerts[i].sourceIP
             << ", error responses = " << alerts[i].eventCount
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
    // TEST 1: Ten HTTP errors within five minutes.
    vector<Event> test1;

    for (int i = 0; i < 10; i++)
    {
        string second = to_string(i * 5);

        if (second.length() == 1)
        {
            second = "0" + second;
        }

        test1.push_back(makeHTTPEvent(
            "192.0.2.10",
            "16/Sep/2026:10:00:" + second + " +0600",
            404));
    }

    runTest("TEST 1: Ten HTTP errors", test1, 1);

    // TEST 2: Ten successful HTTP responses.
    vector<Event> test2;

    for (int i = 0; i < 10; i++)
    {
        string second = to_string(i * 5);

        if (second.length() == 1)
        {
            second = "0" + second;
        }

        test2.push_back(makeHTTPEvent(
            "192.0.2.20",
            "16/Sep/2026:10:00:" + second + " +0600",
            200));
    }

    runTest("TEST 2: Successful responses only", test2, 0);

    // TEST 3: Ten errors spread across ten minutes.
    vector<Event> test3;

    for (int i = 0; i < 10; i++)
    {
        string minute = to_string(i);

        if (minute.length() == 1)
        {
            minute = "0" + minute;
        }

        test3.push_back(makeHTTPEvent(
            "192.0.2.30",
            "16/Sep/2026:10:" + minute + ":00 +0600",
            500));
    }

    runTest("TEST 3: Errors outside five-minute window", test3, 0);

    // TEST 4: Two IPs, each generating ten HTTP errors.
    vector<Event> test4;

    for (int i = 0; i < 10; i++)
    {
        string second = to_string(i * 5);

        if (second.length() == 1)
        {
            second = "0" + second;
        }

        test4.push_back(makeHTTPEvent(
            "192.0.2.40",
            "16/Sep/2026:11:00:" + second + " +0600",
            404));

        test4.push_back(makeHTTPEvent(
            "192.0.2.50",
            "16/Sep/2026:11:00:" + second + " +0600",
            503));
    }

    runTest("TEST 4: Two different IPs", test4, 2);

    return 0;
}