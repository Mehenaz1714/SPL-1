<<<<<<< HEAD
#include "detection.h"
#include "time_utils.h"

#include <iostream>
#include <algorithm>
#include <unordered_map>

using namespace std;

// Check whether two IP addresses are equal.
bool sameIP(const string &ip1, const string &ip2)
{
    return ip1 == ip2;
}

// Check whether an event is a failed SSH login.
bool isFailedSSH(const Event &event)
{
    return event.type == SSH &&
           event.authResult == AUTH_FAILED &&
           !event.sourceIP.empty();
}

// Calculate the absolute difference between two timestamps.
long long absoluteDifference(long long a, long long b)
{
    if (a >= b)
    {
        return a - b;
    }

    return b - a;
}

// Detect SSH brute-force activity.

vector<Alert> detectSSHBruteForce(
    const vector<Event> &events,
    int threshold,
    long long windowSeconds,
    long long suppressionSeconds)
{
    vector<Alert> alerts;

    int totalEvents = (int)events.size();

    // Store the converted timestamp of every event.
    vector<long long> eventTimes(totalEvents, 0);

    // Record which events have valid timestamps.
    vector<bool> validTime(totalEvents, false);

    // Step 1: Convert SSH timestamps into seconds.
    for (int i = 0; i < totalEvents; i++)
    {
        if (events[i].type != SSH)
        {
            continue;
        }

        TimestampParts parts;

        if (parseTimestamp(events[i].timestamp, true, parts))
        {
            eventTimes[i] = timestampToSeconds(parts);
            validTime[i] = true;
        }
    }

    // Store candidate event indices.
    vector<int> candidates;

    // Step 2: Find events that reach the threshold.
    for (int i = 0; i < totalEvents; i++)
    {
        if (!isFailedSSH(events[i]) || !validTime[i])
        {
            continue;
        }

        long long currentTime = eventTimes[i];
        int failureCount = 0;

        // Count failures from the same IP within the window.
        for (int j = 0; j < totalEvents; j++)
        {
            if (!isFailedSSH(events[j]) || !validTime[j])
            {
                continue;
            }

            if (!sameIP(events[i].sourceIP, events[j].sourceIP))
            {
                continue;
            }

            long long otherTime = eventTimes[j];

            if (otherTime <= currentTime &&
                currentTime - otherTime <= windowSeconds)
            {
                failureCount++;
            }
        }

        if (failureCount >= threshold)
        {
            candidates.push_back(i);
        }
    }

    // Step 3: Sort candidate indices by timestamp manually.
    for (int i = 0; i < (int)candidates.size() - 1; i++)
    {
        int earliest = i;

        for (int j = i + 1; j < (int)candidates.size(); j++)
        {
            if (eventTimes[candidates[j]] <
                eventTimes[candidates[earliest]])
            {
                earliest = j;
            }
        }

        if (earliest != i)
        {
            int temp = candidates[i];
            candidates[i] = candidates[earliest];
            candidates[earliest] = temp;
        }
    }

    // Step 4: Create alerts and suppress duplicates.
    vector<long long> alertTimes;

    for (int c = 0; c < (int)candidates.size(); c++)
    {
        int anchorIndex = candidates[c];
        long long currentTime = eventTimes[anchorIndex];

        bool duplicate = false;

        for (int a = 0; a < (int)alerts.size(); a++)
        {
            if (sameIP(
                    alerts[a].sourceIP,
                    events[anchorIndex].sourceIP))
            {
                long long difference =
                    absoluteDifference(currentTime, alertTimes[a]);

                if (difference <= suppressionSeconds)
                {
                    duplicate = true;
                    break;
                }
            }
        }

        if (duplicate)
        {
            continue;
        }

        Alert alert;

        alert.ruleID = "R1";
        alert.ruleName = "SSH Brute-Force";
        alert.severity = "HIGH";
        alert.sourceIP = events[anchorIndex].sourceIP;
        alert.firstEventTime = events[anchorIndex].timestamp;
        alert.lastEventTime = events[anchorIndex].timestamp;
        alert.reason =
            "Repeated failed SSH login attempts from the same IP "
            "within the configured time window.";

        alert.eventCount = 0;

        long long earliestTime = currentTime;

        // Step 5: Collect unique log lines from the triggering window.
        for (int j = 0; j < totalEvents; j++)
        {
            if (!isFailedSSH(events[j]) || !validTime[j])
            {
                continue;
            }

            if (!sameIP(
                    events[j].sourceIP,
                    events[anchorIndex].sourceIP))
            {
                continue;
            }

            long long eventTime = eventTimes[j];

            if (eventTime <= currentTime &&
                currentTime - eventTime <= windowSeconds)
            {
                // Check whether this exact raw log is already in evidence.
                bool alreadyAdded = false;

                for (int k = 0; k < (int)alert.evidence.size(); k++)
                {
                    if (alert.evidence[k] == events[j].rawLog)
                    {
                        alreadyAdded = true;
                        break;
                    }
                }

                // Update the earliest timestamp independently of deduplication.
                if (eventTime < earliestTime)
                {
                    earliestTime = eventTime;
                    alert.firstEventTime = events[j].timestamp;
                }

                if (!alreadyAdded)
                {
                    alert.eventCount++;
                    alert.evidence.push_back(events[j].rawLog);
                }
            }
        }

        alerts.push_back(alert);
        alertTimes.push_back(currentTime);
    }

    return alerts;
}

// Detect a successful SSH login after repeated failures.

bool isSuccessfulSSH(const Event &event)
{
    return event.type == SSH &&
           event.authResult == AUTH_SUCCESS &&
           !event.sourceIP.empty();
}

vector<Alert> detectSuccessfulLoginAfterFailures(
    const vector<Event> &events,
    int threshold,
    long long windowSeconds,
    long long suppressionSeconds)
{
    vector<Alert> alerts;

    int totalEvents = (int)events.size();

    // Store the converted timestamp of every event.
    vector<long long> eventTimes(totalEvents, 0);

    // Record which events have valid timestamps.
    vector<bool> validTime(totalEvents, false);

    // Step 1: Convert SSH timestamps into seconds.
    for (int i = 0; i < totalEvents; i++)
    {
        if (events[i].type != SSH)
        {
            continue;
        }

        TimestampParts parts;

        if (parseTimestamp(events[i].timestamp, true, parts))
        {
            eventTimes[i] = timestampToSeconds(parts);
            validTime[i] = true;
        }
    }

    // Step 2: Find successful logins that meet the rule.
    vector<int> candidates;

    for (int i = 0; i < totalEvents; i++)
    {
        if (!isSuccessfulSSH(events[i]) || !validTime[i])
        {
            continue;
        }

        long long successTime = eventTimes[i];
        int failureCount = 0;

        // Count failures from the same IP before the successful login.
        for (int j = 0; j < totalEvents; j++)
        {
            if (!isFailedSSH(events[j]) || !validTime[j])
            {
                continue;
            }

            if (!sameIP(events[i].sourceIP, events[j].sourceIP))
            {
                continue;
            }

            long long failureTime = eventTimes[j];

            if (failureTime <= successTime &&
                successTime - failureTime <= windowSeconds)
            {
                failureCount++;
            }
        }

        if (failureCount >= threshold)
        {
            candidates.push_back(i);
        }
    }

    // Step 3: Sort qualifying successful logins by time manually.
    for (int i = 0; i < (int)candidates.size() - 1; i++)
    {
        int earliest = i;

        for (int j = i + 1; j < (int)candidates.size(); j++)
        {
            if (eventTimes[candidates[j]] <
                eventTimes[candidates[earliest]])
            {
                earliest = j;
            }
        }

        if (earliest != i)
        {
            int temp = candidates[i];
            candidates[i] = candidates[earliest];
            candidates[earliest] = temp;
        }
    }

    // Step 4: Generate alerts and suppress duplicates.
    vector<long long> alertTimes;

    for (int c = 0; c < (int)candidates.size(); c++)
    {
        int successIndex = candidates[c];
        long long successTime = eventTimes[successIndex];

        bool duplicate = false;

        for (int a = 0; a < (int)alerts.size(); a++)
        {
            if (sameIP(
                    alerts[a].sourceIP,
                    events[successIndex].sourceIP))
            {
                long long difference =
                    absoluteDifference(successTime, alertTimes[a]);

                if (difference <= suppressionSeconds)
                {
                    duplicate = true;
                    break;
                }
            }
        }

        if (duplicate)
        {
            continue;
        }

        Alert alert;

        alert.ruleID = "R2";
        alert.ruleName = "Successful Login After Repeated Failures";
        alert.severity = "CRITICAL";
        alert.sourceIP = events[successIndex].sourceIP;

        alert.firstEventTime = events[successIndex].timestamp;
        alert.lastEventTime = events[successIndex].timestamp;

        alert.reason =
            "A successful SSH login occurred after repeated failed "
            "login attempts from the same IP within the configured "
            "time window.";

        alert.eventCount = 0;

        long long earliestFailureTime = successTime;

        // Step 5: Collect unique failed-login evidence.
        for (int j = 0; j < totalEvents; j++)
        {
            if (!isFailedSSH(events[j]) || !validTime[j])
            {
                continue;
            }

            if (!sameIP(
                    events[j].sourceIP,
                    events[successIndex].sourceIP))
            {
                continue;
            }

            long long failureTime = eventTimes[j];

            if (failureTime <= successTime &&
                successTime - failureTime <= windowSeconds)
            {
                bool alreadyAdded = false;

                for (int k = 0; k < (int)alert.evidence.size(); k++)
                {
                    if (alert.evidence[k] == events[j].rawLog)
                    {
                        alreadyAdded = true;
                        break;
                    }
                }

                if (failureTime < earliestFailureTime)
                {
                    earliestFailureTime = failureTime;
                    alert.firstEventTime = events[j].timestamp;
                }

                if (!alreadyAdded)
                {
                    alert.eventCount++;
                    alert.evidence.push_back(events[j].rawLog);
                }
            }
        }

        // Step 6: Add the successful login if it is not already present.
        bool successAlreadyAdded = false;

        for (int k = 0; k < (int)alert.evidence.size(); k++)
        {
            if (alert.evidence[k] == events[successIndex].rawLog)
            {
                successAlreadyAdded = true;
                break;
            }
        }

        if (!successAlreadyAdded)
        {
            alert.evidence.push_back(events[successIndex].rawLog);
            alert.eventCount++;
        }

        alert.lastEventTime = events[successIndex].timestamp;

        alerts.push_back(alert);
        alertTimes.push_back(successTime);
    }

    return alerts;
}

// Detect SSH username enumeration.
vector<Alert> detectSSHUsernameEnumeration(
    const vector<Event> &events,
    int threshold,
    long long windowSeconds,
    long long suppressionSeconds)
{
    vector<Alert> alerts;

    int totalEvents = (int)events.size();

    vector<long long> eventTimes(totalEvents, 0);
    vector<bool> validTime(totalEvents, false);

    // Step 1: Convert SSH timestamps into seconds.
    for (int i = 0; i < totalEvents; i++)
    {
        if (events[i].type != SSH)
        {
            continue;
        }

        TimestampParts parts;

        if (parseTimestamp(events[i].timestamp, true, parts))
        {
            eventTimes[i] = timestampToSeconds(parts);
            validTime[i] = true;
        }
    }

    // Step 2: Find events that reach the distinct-username threshold.
    vector<int> candidates;

    for (int i = 0; i < totalEvents; i++)
    {
        if (!isFailedSSH(events[i]) ||
            !validTime[i] ||
            events[i].username.empty())
        {
            continue;
        }

        long long currentTime = eventTimes[i];

        vector<string> distinctUsernames;

        for (int j = 0; j < totalEvents; j++)
        {
            if (!isFailedSSH(events[j]) ||
                !validTime[j] ||
                events[j].username.empty())
            {
                continue;
            }

            if (!sameIP(events[i].sourceIP, events[j].sourceIP))
            {
                continue;
            }

            long long otherTime = eventTimes[j];

            if (otherTime > currentTime ||
                currentTime - otherTime > windowSeconds)
            {
                continue;
            }

            // Check manually whether this username was already counted.
            bool alreadyExists = false;

            for (int u = 0; u < (int)distinctUsernames.size(); u++)
            {
                if (distinctUsernames[u] == events[j].username)
                {
                    alreadyExists = true;
                    break;
                }
            }

            if (!alreadyExists)
            {
                distinctUsernames.push_back(events[j].username);
            }
        }

        if ((int)distinctUsernames.size() >= threshold)
        {
            candidates.push_back(i);
        }
    }

    // Step 3: Sort candidates by timestamp using selection sort.
    for (int i = 0; i < (int)candidates.size() - 1; i++)
    {
        int earliest = i;

        for (int j = i + 1; j < (int)candidates.size(); j++)
        {
            if (eventTimes[candidates[j]] <
                eventTimes[candidates[earliest]])
            {
                earliest = j;
            }
        }

        if (earliest != i)
        {
            int temp = candidates[i];
            candidates[i] = candidates[earliest];
            candidates[earliest] = temp;
        }
    }

    // Step 4: Generate alerts and suppress duplicates.
    vector<long long> alertTimes;

    for (int c = 0; c < (int)candidates.size(); c++)
    {
        int anchorIndex = candidates[c];
        long long currentTime = eventTimes[anchorIndex];

        bool duplicate = false;

        for (int a = 0; a < (int)alerts.size(); a++)
        {
            if (sameIP(
                    alerts[a].sourceIP,
                    events[anchorIndex].sourceIP))
            {
                if (absoluteDifference(currentTime, alertTimes[a]) <= suppressionSeconds)
                {
                    duplicate = true;
                    break;
                }
            }
        }

        if (duplicate)
        {
            continue;
        }

        Alert alert;

        alert.ruleID = "R3";
        alert.ruleName = "SSH Username Enumeration";
        alert.severity = "HIGH";
        alert.sourceIP = events[anchorIndex].sourceIP;

        alert.firstEventTime = events[anchorIndex].timestamp;
        alert.lastEventTime = events[anchorIndex].timestamp;

        alert.reason =
            "Multiple distinct usernames were used in failed SSH "
            "login attempts from the same IP within the configured "
            "time window.";

        alert.eventCount = 0;

        long long earliestTime = currentTime;
        long long latestTime = currentTime;

        vector<string> distinctUsernames;

        // Step 5: Collect evidence and distinct usernames.
        for (int j = 0; j < totalEvents; j++)
        {
            if (!isFailedSSH(events[j]) ||
                !validTime[j] ||
                events[j].username.empty())
            {
                continue;
            }

            if (!sameIP(
                    events[j].sourceIP,
                    events[anchorIndex].sourceIP))
            {
                continue;
            }

            long long eventTime = eventTimes[j];

            if (eventTime > currentTime ||
                currentTime - eventTime > windowSeconds)
            {
                continue;
            }

            alert.evidence.push_back(events[j].rawLog);

            if (eventTime < earliestTime)
            {
                earliestTime = eventTime;
                alert.firstEventTime = events[j].timestamp;
            }

            if (eventTime > latestTime)
            {
                latestTime = eventTime;
                alert.lastEventTime = events[j].timestamp;
            }

            // Count each username only once.
            bool alreadyExists = false;

            for (int u = 0; u < (int)distinctUsernames.size(); u++)
            {
                if (distinctUsernames[u] == events[j].username)
                {
                    alreadyExists = true;
                    break;
                }
            }

            if (!alreadyExists)
            {
                distinctUsernames.push_back(events[j].username);
            }
        }

        alert.eventCount = (int)distinctUsernames.size();

        alerts.push_back(alert);
        alertTimes.push_back(currentTime);
    }

    return alerts;
}

// detect web resource probing from same source ip

vector<Alert> detectWebResourceProbing(
    const vector<Event> &events,
    int threshold,
    long long windowSeconds,
    long long suppressionSeconds)
{
    vector<Alert> alerts;

    struct WebRecord
    {
        int eventIndex;
        long long time;
    };

    vector<WebRecord> records;

    // Diagnostic counters
    int totalWebEvents = 0;
    int emptyIPCount = 0;
    int emptyTargetCount = 0;
    int invalidTimestampCount = 0;

    // Step 1: Keep only valid, timestamped Web events.
    for (int i = 0; i < (int)events.size(); i++)
    {
        if (events[i].type != WEB)
        {
            continue;
        }

        totalWebEvents++;

        if (events[i].sourceIP.empty())
        {
            emptyIPCount++;
            continue;
        }

        if (events[i].target.empty())
        {
            emptyTargetCount++;
            continue;
        }

        TimestampParts parts;

        if (!parseTimestamp(events[i].timestamp, false, parts))
        {
            invalidTimestampCount++;
            continue;
        }

        WebRecord record;
        record.eventIndex = i;
        record.time = timestampToSeconds(parts);

        records.push_back(record);
    }

    cout << "\n========== R4 Diagnostic ==========\n";
    cout << "Total Web events: " << totalWebEvents << '\n';
    cout << "Events with empty source IP: " << emptyIPCount << '\n';
    cout << "Events with empty target: " << emptyTargetCount << '\n';
    cout << "Events with invalid timestamps: "
         << invalidTimestampCount << '\n';
    cout << "Valid Web records: " << records.size() << '\n';
    cout << "Threshold: " << threshold << '\n';
    cout << "Window (seconds): " << windowSeconds << '\n';
    cout << "Suppression (seconds): " << suppressionSeconds << '\n';

    // Step 2: Sort records by source IP and then timestamp.
    sort(records.begin(), records.end(),
         [&events](const WebRecord &a, const WebRecord &b)
         {
             const string &ipA = events[a.eventIndex].sourceIP;
             const string &ipB = events[b.eventIndex].sourceIP;

             if (ipA != ipB)
             {
                 return ipA < ipB;
             }

             return a.time < b.time;
         });

    struct Candidate
    {
        int start;
        int end;
        long long time;
        string sourceIP;
    };

    vector<Candidate> candidates;

    // Step 3: Process each source IP separately.
    int groupStart = 0;

    while (groupStart < (int)records.size())
    {
        string currentIP =
            events[records[groupStart].eventIndex].sourceIP;

        int groupEnd = groupStart;

        while (groupEnd < (int)records.size() &&
               events[records[groupEnd].eventIndex].sourceIP == currentIP)
        {
            groupEnd++;
        }

        unordered_map<string, int> pathCounts;

        int left = groupStart;
        int maxDistinctPaths = 0;

        // Move the right boundary through this IP's events.
        for (int right = groupStart; right < groupEnd; right++)
        {
            long long currentTime = records[right].time;

            // Remove events outside the trailing time window.
            while (left < right &&
                   currentTime - records[left].time > windowSeconds)
            {
                const string &oldPath =
                    events[records[left].eventIndex].target;

                pathCounts[oldPath]--;

                if (pathCounts[oldPath] == 0)
                {
                    pathCounts.erase(oldPath);
                }

                left++;
            }

            const string &path =
                events[records[right].eventIndex].target;

            pathCounts[path]++;

            // Track the maximum number of distinct paths.
            if ((int)pathCounts.size() > maxDistinctPaths)
            {
                maxDistinctPaths = (int)pathCounts.size();
            }

            // Generate a candidate when the threshold is reached.
            if ((int)pathCounts.size() >= threshold)
            {
                Candidate candidate;

                candidate.start = left;
                candidate.end = right;
                candidate.time = currentTime;
                candidate.sourceIP = currentIP;

                candidates.push_back(candidate);
            }
        }

        cout << "IP: " << currentIP
             << " | Web records: " << groupEnd - groupStart
             << " | Maximum distinct paths in window: "
             << maxDistinctPaths << '\n';

        groupStart = groupEnd;
    }

    cout << "Total candidates generated: "
         << candidates.size() << '\n';

    // Step 4: Sort candidates by time.
    sort(candidates.begin(), candidates.end(),
         [](const Candidate &a, const Candidate &b)
         {
             return a.time < b.time;
         });

    // Track the most recent alert time for each source IP.
    unordered_map<string, long long> lastAlertTime;

    int suppressedCandidates = 0;

    // Step 5: Generate alerts and suppress duplicates.
    for (int c = 0; c < (int)candidates.size(); c++)
    {
        const Candidate &candidate = candidates[c];

        auto previous = lastAlertTime.find(candidate.sourceIP);

        if (previous != lastAlertTime.end() &&
            candidate.time >= previous->second &&
            candidate.time - previous->second <= suppressionSeconds)
        {
            suppressedCandidates++;
            continue;
        }

        Alert alert;

        alert.ruleID = "R4";
        alert.ruleName = "Web Resource Probing";
        alert.severity = "HIGH";
        alert.sourceIP = candidate.sourceIP;

        alert.firstEventTime =
            events[records[candidate.start].eventIndex].timestamp;

        alert.lastEventTime =
            events[records[candidate.end].eventIndex].timestamp;

        alert.reason =
            "The same IP requested multiple distinct web resources "
            "within the configured time window.";

        alert.eventCount = 0;

        unordered_map<string, bool> distinctPaths;

        for (int j = candidate.start; j <= candidate.end; j++)
        {
            int index = records[j].eventIndex;

            alert.evidence.push_back(events[index].rawLog);
            distinctPaths[events[index].target] = true;
        }

        alert.eventCount = (int)distinctPaths.size();

        alerts.push_back(alert);
        lastAlertTime[candidate.sourceIP] = candidate.time;
    }

    cout << "Candidates suppressed: " << suppressedCandidates << '\n';
    cout << "Final R4 alerts: " << alerts.size() << '\n';
    cout << "===================================\n";

    return alerts;
}
// Detect repeated HTTP errors from the same source IP.
vector<Alert> detectRepeatedHTTPErrors(
    const vector<Event> &events,
    int threshold,
    long long windowSeconds,
    long long suppressionSeconds)
{
    vector<Alert> alerts;

    int totalEvents = (int)events.size();

    vector<long long> eventTimes(totalEvents, 0);
    vector<bool> validTime(totalEvents, false);

    // Step 1: Convert web event timestamps into seconds.
    for (int i = 0; i < totalEvents; i++)
    {
        if (events[i].type != WEB)
        {
            continue;
        }

        TimestampParts parts;

        if (parseTimestamp(events[i].timestamp, false, parts))
        {
            eventTimes[i] = timestampToSeconds(parts);
            validTime[i] = true;
        }
    }

    // Step 2: Find HTTP error events.
    vector<int> candidates;

    for (int i = 0; i < totalEvents; i++)
    {
        if (events[i].type != WEB ||
            events[i].sourceIP.empty() ||
            !validTime[i] ||
            events[i].status < 400 ||
            events[i].status > 599)
        {
            continue;
        }

        long long currentTime = eventTimes[i];
        int errorCount = 0;

        // Count errors from the same IP within the time window.
        for (int j = 0; j < totalEvents; j++)
        {
            if (events[j].type != WEB ||
                events[j].sourceIP.empty() ||
                !validTime[j] ||
                events[j].status < 400 ||
                events[j].status > 599)
            {
                continue;
            }

            if (events[i].sourceIP != events[j].sourceIP)
            {
                continue;
            }

            long long otherTime = eventTimes[j];

            if (otherTime > currentTime ||
                currentTime - otherTime > windowSeconds)
            {
                continue;
            }

            errorCount++;
        }

        if (errorCount >= threshold)
        {
            candidates.push_back(i);
        }
    }

    // Step 3: Sort candidates by event time using selection sort.
    for (int i = 0; i < (int)candidates.size() - 1; i++)
    {
        int earliest = i;

        for (int j = i + 1; j < (int)candidates.size(); j++)
        {
            if (eventTimes[candidates[j]] <
                eventTimes[candidates[earliest]])
            {
                earliest = j;
            }
        }

        if (earliest != i)
        {
            int temp = candidates[i];
            candidates[i] = candidates[earliest];
            candidates[earliest] = temp;
        }
    }

    // Step 4: Generate alerts and suppress duplicate alerts.
    vector<long long> alertTimes;

    for (int c = 0; c < (int)candidates.size(); c++)
    {
        int anchorIndex = candidates[c];
        long long currentTime = eventTimes[anchorIndex];

        bool duplicate = false;

        for (int a = 0; a < (int)alerts.size(); a++)
        {
            if (alerts[a].sourceIP == events[anchorIndex].sourceIP &&
                absoluteDifference(currentTime, alertTimes[a]) <= suppressionSeconds)
            {
                duplicate = true;
                break;
            }
        }

        if (duplicate)
        {
            continue;
        }

        Alert alert;

        alert.ruleID = "R5";
        alert.ruleName = "Repeated HTTP Errors";
        alert.severity = "HIGH";
        alert.sourceIP = events[anchorIndex].sourceIP;

        alert.firstEventTime = events[anchorIndex].timestamp;
        alert.lastEventTime = events[anchorIndex].timestamp;

        alert.reason =
            "The same IP generated multiple HTTP error responses "
            "within the configured time window.";

        alert.eventCount = 0;

        long long earliestTime = currentTime;
        long long latestTime = currentTime;

        // Step 5: Collect evidence for this alert.
        for (int j = 0; j < totalEvents; j++)
        {
            if (events[j].type != WEB ||
                events[j].sourceIP.empty() ||
                !validTime[j] ||
                events[j].status < 400 ||
                events[j].status > 599)
            {
                continue;
            }

            if (events[j].sourceIP != events[anchorIndex].sourceIP)
            {
                continue;
            }

            long long eventTime = eventTimes[j];

            if (eventTime > currentTime ||
                currentTime - eventTime > windowSeconds)
            {
                continue;
            }

            alert.evidence.push_back(events[j].rawLog);
            alert.eventCount++;

            if (eventTime < earliestTime)
            {
                earliestTime = eventTime;
                alert.firstEventTime = events[j].timestamp;
            }

            if (eventTime > latestTime)
            {
                latestTime = eventTime;
                alert.lastEventTime = events[j].timestamp;
            }
        }

        alerts.push_back(alert);
        alertTimes.push_back(currentTime);
    }

    return alerts;
}

// Detect suspicious outbound activity.
vector<Alert> detectSuspiciousOutboundActivity(
    const vector<Event> &events,
    long long largeTransferBytes,
    long long suppressionSeconds)
{
    vector<Alert> alerts;

    int totalEvents = (int)events.size();

    vector<long long> eventTimes(totalEvents, 0);
    vector<bool> validTime(totalEvents, false);

    // Step 1: Convert outbound timestamps into seconds.
    for (int i = 0; i < totalEvents; i++)
    {
        if (events[i].type != OUTBOUND)
        {
            continue;
        }

        TimestampParts parts;

        if (parseTimestamp(events[i].timestamp, false, parts))
        {
            eventTimes[i] = timestampToSeconds(parts);
            validTime[i] = true;
        }
    }

    // Step 2: Examine each outbound event.
    for (int i = 0; i < totalEvents; i++)
    {
        if (events[i].type != OUTBOUND ||
            events[i].sourceIP.empty() ||
            !validTime[i])
        {
            continue;
        }

        bool largeTransfer =
            events[i].responseSize >= largeTransferBytes;

        bool suspiciousDestination = false;

        // Check destination URL for configured keywords.
        if (events[i].target.find("luckybet") != string::npos ||
            events[i].target.find("casino-login") != string::npos ||
            events[i].target.find("collector") != string::npos)
        {
            suspiciousDestination = true;
        }

        // Skip events that satisfy neither condition.
        if (!largeTransfer && !suspiciousDestination)
        {
            continue;
        }

        long long currentTime = eventTimes[i];

        // Step 3: Suppress duplicate alerts for the same IP.
        bool duplicate = false;

        for (int a = 0; a < (int)alerts.size(); a++)
        {
            if (alerts[a].sourceIP == events[i].sourceIP)
            {
                TimestampParts previousParts;

                if (parseTimestamp(
                        alerts[a].lastEventTime, false, previousParts))
                {
                    long long previousTime =
                        timestampToSeconds(previousParts);

                    if (absoluteDifference(
                            currentTime, previousTime) <= suppressionSeconds)
                    {
                        duplicate = true;
                        break;
                    }
                }
            }
        }

        if (duplicate)
        {
            continue;
        }

        // Step 4: Create an alert.
        Alert alert;

        alert.ruleID = "R6";
        alert.ruleName = "Suspicious Outbound Activity";
        alert.severity = "HIGH";
        alert.sourceIP = events[i].sourceIP;

        alert.firstEventTime = events[i].timestamp;
        alert.lastEventTime = events[i].timestamp;

        alert.eventCount = 1;
        alert.evidence.push_back(events[i].rawLog);

        if (largeTransfer && suspiciousDestination)
        {
            alert.reason =
                "Outbound event has both a large response size "
                "and a destination matching a configured keyword.";
        }
        else if (largeTransfer)
        {
            alert.reason =
                "Outbound event has a response size above "
                "the configured threshold.";
        }
        else
        {
            alert.reason =
                "Outbound destination matches a configured "
                "suspicious keyword.";
        }

        alerts.push_back(alert);
    }

    return alerts;
}

// Return the log category associated with a detection rule.
// SSH = 1, WEB = 2, OUTBOUND = 3.
int getRuleCategory(const string &ruleID)
{
    if (ruleID == "R1" ||
        ruleID == "R2" ||
        ruleID == "R3")
    {
        return 1;
    }

    if (ruleID == "R4" ||
        ruleID == "R5")
    {
        return 2;
    }

    if (ruleID == "R6")
    {
        return 3;
    }

    return 0;
}

// Parse an alert timestamp according to its log category.
bool parseAlertTime(
    const Alert &alert,
    const string &timestamp,
    TimestampParts &parts)
{
    int category = getRuleCategory(alert.ruleID);

    if (category == 1)
    {
        return parseTimestamp(timestamp, true, parts);
    }

    if (category == 2 || category == 3)
    {
        return parseTimestamp(timestamp, false, parts);
    }

    return false;
}

// Detect related alerts across different log categories.

vector<Alert> detectCrossLogCorrelation(
    const vector<Event> &events,
    long long windowSeconds,
    long long suppressionSeconds)
{
    vector<Alert> correlatedAlerts;
    vector<long long> correlationTimes;

    // Diagnostic counters
    int totalAlerts = 0;
    int validTimestampAlerts = 0;
    int invalidTimestampAlerts = 0;
    int sameIPPairs = 0;
    int differentCategoryPairs = 0;
    int withinWindowPairs = 0;
    int suppressedPairs = 0;

    // Step 1: Run detection rules R1-R6.
    vector<Alert> sshAlerts =
        detectSSHBruteForce(events);

    vector<Alert> loginAlerts =
        detectSuccessfulLoginAfterFailures(events);

    vector<Alert> usernameAlerts =
        detectSSHUsernameEnumeration(events);

    vector<Alert> webProbeAlerts =
        detectWebResourceProbing(events);

    vector<Alert> webErrorAlerts =
        detectRepeatedHTTPErrors(events);

    vector<Alert> outboundAlerts =
        detectSuspiciousOutboundActivity(events);

    // Combine all alerts.
    vector<Alert> allAlerts;

    for (int i = 0; i < (int)sshAlerts.size(); i++)
        allAlerts.push_back(sshAlerts[i]);

    for (int i = 0; i < (int)loginAlerts.size(); i++)
        allAlerts.push_back(loginAlerts[i]);

    for (int i = 0; i < (int)usernameAlerts.size(); i++)
        allAlerts.push_back(usernameAlerts[i]);

    for (int i = 0; i < (int)webProbeAlerts.size(); i++)
        allAlerts.push_back(webProbeAlerts[i]);

    for (int i = 0; i < (int)webErrorAlerts.size(); i++)
        allAlerts.push_back(webErrorAlerts[i]);

    for (int i = 0; i < (int)outboundAlerts.size(); i++)
        allAlerts.push_back(outboundAlerts[i]);

    totalAlerts = (int)allAlerts.size();

    // Step 2: Convert alert timestamps into numeric timestamps.
    vector<long long> startTimes(totalAlerts, 0);
    vector<long long> endTimes(totalAlerts, 0);
    vector<bool> validTimes(totalAlerts, false);

    for (int i = 0; i < totalAlerts; i++)
    {
        TimestampParts firstParts;
        TimestampParts lastParts;

        bool validFirst = parseAlertTime(
            allAlerts[i],
            allAlerts[i].firstEventTime,
            firstParts);

        bool validLast = parseAlertTime(
            allAlerts[i],
            allAlerts[i].lastEventTime,
            lastParts);

        if (!validFirst || !validLast)
        {
            invalidTimestampAlerts++;

            cout << "[R7 DEBUG] Invalid timestamp"
                 << " | Rule: " << allAlerts[i].ruleID
                 << " | IP: " << allAlerts[i].sourceIP
                 << " | First: " << allAlerts[i].firstEventTime
                 << " | Last: " << allAlerts[i].lastEventTime
                 << '\n';

            continue;
        }

        startTimes[i] = timestampToSeconds(firstParts);
        endTimes[i] = timestampToSeconds(lastParts);

        // Ensure start time is not later than end time.
        if (startTimes[i] > endTimes[i])
        {
            long long temp = startTimes[i];
            startTimes[i] = endTimes[i];
            endTimes[i] = temp;
        }

        validTimes[i] = true;
        validTimestampAlerts++;
    }

    // Step 3: Compare alerts from different categories.
    for (int i = 0; i < totalAlerts; i++)
    {
        if (!validTimes[i] ||
            allAlerts[i].sourceIP.empty())
        {
            continue;
        }

        for (int j = i + 1; j < totalAlerts; j++)
        {
            if (!validTimes[j] ||
                allAlerts[j].sourceIP.empty())
            {
                continue;
            }

            // Both alerts must have the same source IP.
            if (allAlerts[i].sourceIP !=
                allAlerts[j].sourceIP)
            {
                continue;
            }

            sameIPPairs++;

            // Both alerts must belong to different categories.
            int category1 =
                getRuleCategory(allAlerts[i].ruleID);

            int category2 =
                getRuleCategory(allAlerts[j].ruleID);

            if (category1 == 0 ||
                category2 == 0 ||
                category1 == category2)
            {
                cout << "[R7 DEBUG] Pair rejected by category"
                     << " | Rule 1: " << allAlerts[i].ruleID
                     << " (category " << category1 << ")"
                     << " | Rule 2: " << allAlerts[j].ruleID
                     << " (category " << category2 << ")"
                     << " | IP: " << allAlerts[i].sourceIP
                     << '\n';

                continue;
            }

            differentCategoryPairs++;

            // Calculate the gap between alert intervals.
            // Overlapping intervals have a gap of zero.
            long long gap = 0;

            if (endTimes[i] < startTimes[j])
            {
                gap = startTimes[j] - endTimes[i];
            }
            else if (endTimes[j] < startTimes[i])
            {
                gap = startTimes[i] - endTimes[j];
            }

            // Reject alerts that are too far apart.
            if (gap > windowSeconds)
            {
                continue;
            }

            withinWindowPairs++;

            // Use the later endpoint as the correlation time.
            long long currentCorrelationTime = endTimes[i];

            if (endTimes[j] > currentCorrelationTime)
            {
                currentCorrelationTime = endTimes[j];
            }

            // Step 4: Suppress repeated R7 alerts for this IP.
            bool duplicate = false;

            for (int a = 0;
                 a < (int)correlatedAlerts.size();
                 a++)
            {
                if (correlatedAlerts[a].sourceIP !=
                    allAlerts[i].sourceIP)
                {
                    continue;
                }

                long long difference = absoluteDifference(
                    currentCorrelationTime,
                    correlationTimes[a]);

                if (difference <= suppressionSeconds)
                {
                    duplicate = true;
                    break;
                }
            }

            if (duplicate)
            {
                suppressedPairs++;
                continue;
            }

            // Step 5: Create the cross-log correlation alert.
            Alert alert;

            alert.ruleID = "R7";
            alert.ruleName = "Cross-Log Correlation";
            alert.severity = "CRITICAL";
            alert.sourceIP = allAlerts[i].sourceIP;

            // Choose the earliest start time.
            if (startTimes[i] <= startTimes[j])
            {
                alert.firstEventTime =
                    allAlerts[i].firstEventTime;
            }
            else
            {
                alert.firstEventTime =
                    allAlerts[j].firstEventTime;
            }

            // Choose the latest end time.
            if (endTimes[i] >= endTimes[j])
            {
                alert.lastEventTime =
                    allAlerts[i].lastEventTime;
            }
            else
            {
                alert.lastEventTime =
                    allAlerts[j].lastEventTime;
            }

            alert.reason =
                "Suspicious activities were detected by different "
                "log-based detection rules for the same source IP "
                "within the configured correlation window.";

            alert.eventCount =
                allAlerts[i].eventCount +
                allAlerts[j].eventCount;

            // Preserve evidence from the first alert.
            for (int e = 0;
                 e < (int)allAlerts[i].evidence.size();
                 e++)
            {
                alert.evidence.push_back(
                    allAlerts[i].evidence[e]);
            }

            // Preserve evidence from the second alert.
            for (int e = 0;
                 e < (int)allAlerts[j].evidence.size();
                 e++)
            {
                alert.evidence.push_back(
                    allAlerts[j].evidence[e]);
            }

            correlatedAlerts.push_back(alert);
            correlationTimes.push_back(currentCorrelationTime);

            cout << "[R7 DEBUG] Correlation created"
                 << " | IP: " << alert.sourceIP
                 << " | Rule 1: " << allAlerts[i].ruleID
                 << " | Rule 2: " << allAlerts[j].ruleID
                 << " | Gap: " << gap << " seconds"
                 << '\n';
        }
    }

    // Step 6: Print diagnostic summary.
    cout << "\n========== R7 Diagnostic ==========\n";
    cout << "R1 alerts: " << sshAlerts.size() << '\n';
    cout << "R2 alerts: " << loginAlerts.size() << '\n';
    cout << "R3 alerts: " << usernameAlerts.size() << '\n';
    cout << "R4 alerts: " << webProbeAlerts.size() << '\n';
    cout << "R5 alerts: " << webErrorAlerts.size() << '\n';
    cout << "R6 alerts: " << outboundAlerts.size() << '\n';

    cout << "Total R1-R6 alerts: " << totalAlerts << '\n';
    cout << "Valid timestamp alerts: "
         << validTimestampAlerts << '\n';
    cout << "Invalid timestamp alerts: "
         << invalidTimestampAlerts << '\n';

    cout << "Same-IP pairs: " << sameIPPairs << '\n';
    cout << "Different-category pairs: "
         << differentCategoryPairs << '\n';
    cout << "Pairs within correlation window: "
         << withinWindowPairs << '\n';
    cout << "Pairs suppressed: " << suppressedPairs << '\n';
    cout << "Final R7 alerts: "
         << correlatedAlerts.size() << '\n';
    cout << "===================================\n";

    return correlatedAlerts;
}
=======
#include "detection.h"
#include "time_utils.h"

#include <iostream>

using namespace std;

// Check whether two IP addresses are equal.
bool sameIP(const string &ip1, const string &ip2)
{
    return ip1 == ip2;
}

// Check whether an event is a failed SSH login.
bool isFailedSSH(const Event &event)
{
    return event.type == SSH &&
           event.authResult == AUTH_FAILED &&
           !event.sourceIP.empty();
}

// Calculate the absolute difference between two timestamps.
long long absoluteDifference(long long a, long long b)
{
    if (a >= b)
    {
        return a - b;
    }

    return b - a;
}

// Detect SSH brute-force activity.
vector<Alert> detectSSHBruteForce(
    const vector<Event> &events,
    int threshold,
    long long windowSeconds,
    long long suppressionSeconds)
{
    vector<Alert> alerts;

    int totalEvents = (int)events.size();

    // Store the converted timestamp of every event.
    vector<long long> eventTimes(totalEvents, 0);

    // Record which events have valid timestamps.
    vector<bool> validTime(totalEvents, false);

    // Step 1: Convert SSH timestamps into seconds.
    for (int i = 0; i < totalEvents; i++)
    {
        if (events[i].type != SSH)
        {
            continue;
        }

        TimestampParts parts;

        if (parseTimestamp(events[i].timestamp, true, parts))
        {
            eventTimes[i] = timestampToSeconds(parts);
            validTime[i] = true;
        }
    }

    // Store candidate event indices.
    vector<int> candidates;

    // Step 2: Find events that reach the threshold.
    for (int i = 0; i < totalEvents; i++)
    {
        if (!isFailedSSH(events[i]) || !validTime[i])
        {
            continue;
        }

        long long currentTime = eventTimes[i];
        int failureCount = 0;

        // Count failures from the same IP within
        // the trailing time window.
        for (int j = 0; j < totalEvents; j++)
        {
            if (!isFailedSSH(events[j]) || !validTime[j])
            {
                continue;
            }

            if (!sameIP(events[i].sourceIP, events[j].sourceIP))
            {
                continue;
            }

            long long otherTime = eventTimes[j];

            if (otherTime <= currentTime &&
                currentTime - otherTime <= windowSeconds)
            {
                failureCount++;
            }
        }

        if (failureCount >= threshold)
        {
            candidates.push_back(i);
        }
    }

    // Step 3: Sort candidate indices by timestamp.
    // Implemented manually; no std::sort().
    for (int i = 0; i < (int)candidates.size() - 1; i++)
    {
        int earliest = i;

        for (int j = i + 1; j < (int)candidates.size(); j++)
        {
            if (eventTimes[candidates[j]] <
                eventTimes[candidates[earliest]])
            {
                earliest = j;
            }
        }

        if (earliest != i)
        {
            int temp = candidates[i];
            candidates[i] = candidates[earliest];
            candidates[earliest] = temp;
        }
    }

    // Step 4: Create alerts and suppress duplicates.
    vector<long long> alertTimes;

    for (int c = 0; c < (int)candidates.size(); c++)
    {
        int anchorIndex = candidates[c];

        long long currentTime = eventTimes[anchorIndex];

        bool duplicate = false;

        for (int a = 0; a < (int)alerts.size(); a++)
        {
            if (sameIP(
                    alerts[a].sourceIP,
                    events[anchorIndex].sourceIP))
            {
                long long difference =
                    absoluteDifference(currentTime, alertTimes[a]);

                if (difference <= suppressionSeconds)
                {
                    duplicate = true;
                    break;
                }
            }
        }

        if (duplicate)
        {
            continue;
        }

        Alert alert;

        alert.ruleID = "R1";
        alert.ruleName = "SSH Brute-Force";
        alert.severity = "HIGH";
        alert.sourceIP = events[anchorIndex].sourceIP;
        alert.lastEventTime = events[anchorIndex].timestamp;
        alert.firstEventTime = events[anchorIndex].timestamp;
        alert.reason =
            "Repeated failed SSH login attempts from the same IP "
            "within the configured time window.";

        alert.eventCount = 0;

        long long earliestTime = currentTime;

        // Collect evidence from the triggering window.
        for (int j = 0; j < totalEvents; j++)
        {
            if (!isFailedSSH(events[j]) || !validTime[j])
            {
                continue;
            }

            if (!sameIP(
                    events[j].sourceIP,
                    events[anchorIndex].sourceIP))
            {
                continue;
            }

            long long eventTime = eventTimes[j];

            if (eventTime <= currentTime &&
                currentTime - eventTime <= windowSeconds)
            {
                alert.eventCount++;

                if (eventTime < earliestTime)
                {
                    earliestTime = eventTime;
                    alert.firstEventTime = events[j].timestamp;
                }

                alert.evidence.push_back(events[j].rawLog);
            }
        }

        alerts.push_back(alert);
        alertTimes.push_back(currentTime);
    }

    return alerts;
}
// Check whether an event is a successful SSH login.
bool isSuccessfulSSH(const Event &event)
{
    return event.type == SSH &&
           event.authResult == AUTH_SUCCESS &&
           !event.sourceIP.empty();
}

// Detect a successful SSH login after repeated failures.
vector<Alert> detectSuccessfulLoginAfterFailures(
    const vector<Event> &events,
    int threshold,
    long long windowSeconds,
    long long suppressionSeconds)
{
    vector<Alert> alerts;

    int totalEvents = (int)events.size();

    // Store the converted timestamp of every event.
    vector<long long> eventTimes(totalEvents, 0);

    // Record which events have valid timestamps.
    vector<bool> validTime(totalEvents, false);

    // Step 1: Convert SSH timestamps into seconds.
    for (int i = 0; i < totalEvents; i++)
    {
        if (events[i].type != SSH)
        {
            continue;
        }

        TimestampParts parts;

        if (parseTimestamp(events[i].timestamp, true, parts))
        {
            eventTimes[i] = timestampToSeconds(parts);
            validTime[i] = true;
        }
    }

    // Step 2: Find successful logins that meet the rule.
    vector<int> candidates;

    for (int i = 0; i < totalEvents; i++)
    {
        if (!isSuccessfulSSH(events[i]) || !validTime[i])
        {
            continue;
        }

        long long successTime = eventTimes[i];
        int failureCount = 0;

        // Count failures from the same IP that occurred
        // before this successful login within the window.
        for (int j = 0; j < totalEvents; j++)
        {
            if (!isFailedSSH(events[j]) || !validTime[j])
            {
                continue;
            }

            if (!sameIP(events[i].sourceIP, events[j].sourceIP))
            {
                continue;
            }

            long long failureTime = eventTimes[j];

            if (failureTime <= successTime &&
                successTime - failureTime <= windowSeconds)
            {
                failureCount++;
            }
        }

        if (failureCount >= threshold)
        {
            candidates.push_back(i);
        }
    }

    // Step 3: Sort qualifying successful logins by time.
    // Manual selection sort; no std::sort().
    for (int i = 0; i < (int)candidates.size() - 1; i++)
    {
        int earliest = i;

        for (int j = i + 1; j < (int)candidates.size(); j++)
        {
            if (eventTimes[candidates[j]] <
                eventTimes[candidates[earliest]])
            {
                earliest = j;
            }
        }

        if (earliest != i)
        {
            int temp = candidates[i];
            candidates[i] = candidates[earliest];
            candidates[earliest] = temp;
        }
    }

    // Step 4: Generate alerts and suppress duplicates.
    vector<long long> alertTimes;

    for (int c = 0; c < (int)candidates.size(); c++)
    {
        int successIndex = candidates[c];
        long long successTime = eventTimes[successIndex];

        bool duplicate = false;

        for (int a = 0; a < (int)alerts.size(); a++)
        {
            if (sameIP(
                    alerts[a].sourceIP,
                    events[successIndex].sourceIP))
            {
                long long difference =
                    absoluteDifference(successTime, alertTimes[a]);

                if (difference <= suppressionSeconds)
                {
                    duplicate = true;
                    break;
                }
            }
        }

        if (duplicate)
        {
            continue;
        }

        Alert alert;

        alert.ruleID = "R2";
        alert.ruleName = "Successful Login After Repeated Failures";
        alert.severity = "CRITICAL";
        alert.sourceIP = events[successIndex].sourceIP;

        alert.firstEventTime = events[successIndex].timestamp;
        alert.lastEventTime = events[successIndex].timestamp;

        alert.reason =
            "A successful SSH login occurred after repeated failed "
            "login attempts from the same IP within the configured "
            "time window.";

        alert.eventCount = 0;

        long long earliestFailureTime = successTime;

        // Step 5: Collect failed-login evidence.
        for (int j = 0; j < totalEvents; j++)
        {
            if (!isFailedSSH(events[j]) || !validTime[j])
            {
                continue;
            }

            if (!sameIP(
                    events[j].sourceIP,
                    events[successIndex].sourceIP))
            {
                continue;
            }

            long long failureTime = eventTimes[j];

            if (failureTime <= successTime &&
                successTime - failureTime <= windowSeconds)
            {
                alert.eventCount++;

                if (failureTime < earliestFailureTime)
                {
                    earliestFailureTime = failureTime;
                    alert.firstEventTime = events[j].timestamp;
                }

                alert.evidence.push_back(events[j].rawLog);
            }
        }

        // Add the successful login as the final evidence item.
        alert.evidence.push_back(events[successIndex].rawLog);

        alert.lastEventTime = events[successIndex].timestamp;

        alerts.push_back(alert);
        alertTimes.push_back(successTime);
    }

    return alerts;
}

// Detect SSH username enumeration.
vector<Alert> detectSSHUsernameEnumeration(
    const vector<Event> &events,
    int threshold,
    long long windowSeconds,
    long long suppressionSeconds)
{
    vector<Alert> alerts;

    int totalEvents = (int)events.size();

    vector<long long> eventTimes(totalEvents, 0);
    vector<bool> validTime(totalEvents, false);

    // Step 1: Convert SSH timestamps into seconds.
    for (int i = 0; i < totalEvents; i++)
    {
        if (events[i].type != SSH)
        {
            continue;
        }

        TimestampParts parts;

        if (parseTimestamp(events[i].timestamp, true, parts))
        {
            eventTimes[i] = timestampToSeconds(parts);
            validTime[i] = true;
        }
    }

    // Step 2: Find events that reach the distinct-username threshold.
    vector<int> candidates;

    for (int i = 0; i < totalEvents; i++)
    {
        if (!isFailedSSH(events[i]) ||
            !validTime[i] ||
            events[i].username.empty())
        {
            continue;
        }

        long long currentTime = eventTimes[i];

        vector<string> distinctUsernames;

        for (int j = 0; j < totalEvents; j++)
        {
            if (!isFailedSSH(events[j]) ||
                !validTime[j] ||
                events[j].username.empty())
            {
                continue;
            }

            if (!sameIP(events[i].sourceIP, events[j].sourceIP))
            {
                continue;
            }

            long long otherTime = eventTimes[j];

            if (otherTime > currentTime ||
                currentTime - otherTime > windowSeconds)
            {
                continue;
            }

            // Check manually whether this username was already counted.
            bool alreadyExists = false;

            for (int u = 0; u < (int)distinctUsernames.size(); u++)
            {
                if (distinctUsernames[u] == events[j].username)
                {
                    alreadyExists = true;
                    break;
                }
            }

            if (!alreadyExists)
            {
                distinctUsernames.push_back(events[j].username);
            }
        }

        if ((int)distinctUsernames.size() >= threshold)
        {
            candidates.push_back(i);
        }
    }

    // Step 3: Sort candidates by timestamp using selection sort.
    for (int i = 0; i < (int)candidates.size() - 1; i++)
    {
        int earliest = i;

        for (int j = i + 1; j < (int)candidates.size(); j++)
        {
            if (eventTimes[candidates[j]] <
                eventTimes[candidates[earliest]])
            {
                earliest = j;
            }
        }

        if (earliest != i)
        {
            int temp = candidates[i];
            candidates[i] = candidates[earliest];
            candidates[earliest] = temp;
        }
    }

    // Step 4: Generate alerts and suppress duplicates.
    vector<long long> alertTimes;

    for (int c = 0; c < (int)candidates.size(); c++)
    {
        int anchorIndex = candidates[c];
        long long currentTime = eventTimes[anchorIndex];

        bool duplicate = false;

        for (int a = 0; a < (int)alerts.size(); a++)
        {
            if (sameIP(
                    alerts[a].sourceIP,
                    events[anchorIndex].sourceIP))
            {
                if (absoluteDifference(currentTime, alertTimes[a]) <= suppressionSeconds)
                {
                    duplicate = true;
                    break;
                }
            }
        }

        if (duplicate)
        {
            continue;
        }

        Alert alert;

        alert.ruleID = "R3";
        alert.ruleName = "SSH Username Enumeration";
        alert.severity = "HIGH";
        alert.sourceIP = events[anchorIndex].sourceIP;

        alert.firstEventTime = events[anchorIndex].timestamp;
        alert.lastEventTime = events[anchorIndex].timestamp;

        alert.reason =
            "Multiple distinct usernames were used in failed SSH "
            "login attempts from the same IP within the configured "
            "time window.";

        alert.eventCount = 0;

        long long earliestTime = currentTime;
        long long latestTime = currentTime;

        vector<string> distinctUsernames;

        // Step 5: Collect evidence and distinct usernames.
        for (int j = 0; j < totalEvents; j++)
        {
            if (!isFailedSSH(events[j]) ||
                !validTime[j] ||
                events[j].username.empty())
            {
                continue;
            }

            if (!sameIP(
                    events[j].sourceIP,
                    events[anchorIndex].sourceIP))
            {
                continue;
            }

            long long eventTime = eventTimes[j];

            if (eventTime > currentTime ||
                currentTime - eventTime > windowSeconds)
            {
                continue;
            }

            alert.evidence.push_back(events[j].rawLog);

            if (eventTime < earliestTime)
            {
                earliestTime = eventTime;
                alert.firstEventTime = events[j].timestamp;
            }

            if (eventTime > latestTime)
            {
                latestTime = eventTime;
                alert.lastEventTime = events[j].timestamp;
            }

            // Count each username only once.
            bool alreadyExists = false;

            for (int u = 0; u < (int)distinctUsernames.size(); u++)
            {
                if (distinctUsernames[u] == events[j].username)
                {
                    alreadyExists = true;
                    break;
                }
            }

            if (!alreadyExists)
            {
                distinctUsernames.push_back(events[j].username);
            }
        }

        alert.eventCount = (int)distinctUsernames.size();

        alerts.push_back(alert);
        alertTimes.push_back(currentTime);
    }

    return alerts;
}
>>>>>>> 0d1bf078366ae6f805791ce6d3cf5a2bcef1198d
