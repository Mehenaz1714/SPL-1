#ifndef DETECTION_H
#define DETECTION_H

#include <string>
#include <vector>
#include "event.h"

using namespace std;

struct Alert
{
    string ruleID;
    string ruleName;
    string severity;
    string sourceIP;

    string firstEventTime;
    string lastEventTime;

    string reason;
    int eventCount;

    vector<string> evidence;
};

vector<Alert> detectSSHBruteForce(
    const vector<Event> &events,
    int threshold = 5,
    long long windowSeconds = 300,
    long long suppressionSeconds = 300);

vector<Alert> detectSuccessfulLoginAfterFailures(
    const vector<Event> &events,
    int threshold = 5,
    long long windowSeconds = 300,
    long long suppressionSeconds = 300);

vector<Alert> detectSSHUsernameEnumeration(
    const vector<Event> &events,
    int threshold = 5,
    long long windowSeconds = 300,
    long long suppressionSeconds = 300);

vector<Alert> detectWebResourceProbing(
    const vector<Event> &events,
    int threshold = 10,
    long long windowSeconds = 300,
    long long suppressionSeconds = 300);

vector<Alert> detectRepeatedHTTPErrors(
    const vector<Event> &events,
    int threshold = 10,
    long long windowSeconds = 300,
    long long suppressionSeconds = 300);

vector<Alert> detectSuspiciousOutboundActivity(
    const vector<Event> &events,
    long long largeTransferBytes = 500000,
    long long suppressionSeconds = 300);

// R7 using already generated R1-R6 alerts.
vector<Alert> detectCrossLogCorrelation(
    const vector<Alert> &allAlerts,
    long long windowSeconds = 300,
    long long suppressionSeconds = 300);

// Backward-compatible R7 function for Event-based tests.
vector<Alert> detectCrossLogCorrelation(
    const vector<Event> &events,
    long long windowSeconds = 300,
    long long suppressionSeconds = 300);

#endif
