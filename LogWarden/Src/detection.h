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
<<<<<<< HEAD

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

vector<Alert> detectCrossLogCorrelation(
    const vector<Event> &events,
    long long windowSeconds = 300,
    long long suppressionSeconds = 300);
=======
>>>>>>> 0d1bf078366ae6f805791ce6d3cf5a2bcef1198d

vector<Alert> detectSSHUsernameEnumeration(
    const vector<Event> &events,
    int threshold = 5,
    long long windowSeconds = 300,
    long long suppressionSeconds = 300);
#endif
