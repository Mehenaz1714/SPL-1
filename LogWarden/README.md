
# LogWarden
### Offline Command-Line Log-Based Intrusion Detection System

LogWarden is an offline, rule-based Intrusion Detection System (IDS) developed in C++. It analyzes SSH authentication, Web access, and Outbound activity logs to detect suspicious behavior and generate severity-based alerts with supporting evidence.

## 1. Features

### Log Parsing
- Accepts multiple log-file paths through command-line arguments.
- Reads log files line by line.
- Recognizes SSH, Web, and Outbound log categories.
- Converts parsed records into a common `Event` representation.
- Tracks total lines, successfully parsed events, category counts, and unrecognized lines.
- Handles multiple log formats, including Apache-style outbound records.
- Reports unrecognized log entries separately.

### Intrusion Detection Rules

LogWarden implements seven detection rules.

| Rule | Description | Severity | Detection Condition |
|---|---|---|---|
| R1 | SSH Brute Force | HIGH | At least 5 failed SSH logins from the same IP within 300 seconds |
| R2 | Successful Login After Repeated Failures | CRITICAL | A successful login follows at least 5 failed attempts from the same IP within the configured window |
| R3 | SSH Username Enumeration | HIGH | At least 5 distinct usernames are attempted from the same IP |
| R4 | Web Resource Probing | HIGH | At least 10 distinct web paths are requested from the same IP |
| R5 | Repeated HTTP Errors | HIGH | At least 10 HTTP error responses from the same IP and path |
| R6 | Suspicious Outbound Activity | HIGH | Large outbound transfer or configured suspicious destination indicators |
| R7 | Cross-Log Correlation | CRITICAL | Related alerts from different log categories share the same source IP within the correlation window |

### Additional Detection Features
- Time-window-based detection.
- Duplicate-alert suppression.
- Alert evidence containing relevant events.
- Cross-log correlation across SSH, Web, and Outbound categories.
- Rejection of same-category alert pairs during cross-log correlation.
- Severity-based alert generation.

## 2. Processing Workflow

1. Accept one or more log-file paths through command-line arguments.
2. Open the supplied log files.
3. Read each file line by line.
4. Parse each line using `parseLogLine()`.
5. Store successfully parsed records as `Event` objects.
6. Categorize events as SSH, Web, or Outbound.
7. Run detection rules R1–R6.
8. Perform cross-log correlation using R7.
9. Generate alerts containing rule information, source IP, severity, event counts, and evidence.
10. Display parsing statistics, security alerts, and unrecognized log warnings.
11. In evaluation mode, compare detected alerts against ground-truth labels.

## 3. Detection Testing

The detection rules were tested using separate test programs and controlled log inputs.

### R1 — SSH Brute Force
- Two different IPs independently reached the threshold: 2 alerts.
- Five failures outside the configured time window: 0 alerts.
- Repeated qualifying events during the suppression period: duplicate alert suppression tested.

### R2 — Successful Login After Repeated Failures
- Five failed attempts followed by a successful login.
- Expected result: 1 CRITICAL alert.
- Same-IP and different-IP scenarios were tested.
- Events outside the configured time window were tested.

### R3 — SSH Username Enumeration
- Five distinct usernames from the same IP: alert generated.
- Repeated attempts using the same username: no enumeration alert.
- Attempts outside the configured time window: no alert.
- Separate IPs tested independently.

### R4 — Web Resource Probing
- Ten distinct paths from the same IP: alert generated.
- Repeated requests to the same path: no distinct-path enumeration alert.
- Requests outside the configured time window: no alert.

### R5 — Repeated HTTP Errors
- Tested repeated HTTP error activity against the configured threshold.
- Detection tested separately from other Web rules.

### R6 — Suspicious Outbound Activity
- Tested outbound activity against the configured transfer-size threshold.
- Detection tested separately from SSH and Web rules.

### R7 — Cross-Log Correlation
The following scenarios were tested:
- SSH + Web alerts from the same IP: correlation generated.
- SSH + Outbound alerts from the same IP: correlation generated.
- Web + Outbound alerts from the same IP: correlation generated.
- Same-category alert pairs: rejected.
- Repeated correlations during the suppression interval: suppressed.

R7 requires different log categories, a matching source IP, and events within the configured correlation window.

## 4. Parsing Statistics

A benchmark parsing run using four older input log files produced the following results:

| Metric | Result |
|---|---:|
| Log files supplied | 4 |
| Total lines read | 142,240 |
| Successfully parsed events | 142,217 |
| SSH events | 116 |
| Web events | 142,073 |
| Outbound events | 28 |
| Unrecognized lines | 1 |

The difference between total lines read and successfully parsed events should not automatically be treated as unrecognized records because empty and comment lines may be skipped.

## 5. Training and Evaluation Datasets

Separate generated datasets were used for training and evaluation.

| Dataset | Total Records |
|---|---:|
| Training | 12,000 |
| Evaluation | 6,000 |

The evaluation dataset contains 88 malicious ground-truth labels.

### Evaluation Parsing Statistics

| Metric | Result |
|---|---:|
| Total lines read | 6,000 |
| Successfully parsed | 6,000 |
| SSH events | 2,372 |
| Web events | 2,868 |
| Outbound events | 760 |
| Unrecognized lines | 0 |

### Detection Results

| Rule | TP | FP | FN |
|---|---:|---:|---:|
| R1 | 24 | 0 | 0 |
| R2 | 8 | 0 | 0 |
| R3 | 8 | 0 | 0 |
| R4 | 16 | 0 | 0 |
| R5 | 8 | 0 | 0 |
| R6 | 16 | 0 | 0 |
| R7 | 8 | 0 | 0 |
| **Overall** | **88** | **0** | **0** |

### Overall Evaluation Metrics

| Metric | Result |
|---|---:|
| Malicious ground-truth labels | 88 |
| True Positives | 88 |
| False Positives | 0 |
| False Negatives | 0 |
| Precision | 100% |
| Recall | 100% |
| F1-score | 100% |

These results apply to the generated evaluation dataset and do not guarantee equivalent accuracy on real-world logs.

## 6. Performance Benchmark

The evaluation run was measured using `/usr/bin/time -v`.

| Metric | Result |
|---|---:|
| Evaluation records | 6,000 |
| Application processing time | 1,044.02 ms |
| Wall-clock time | 1.08 seconds |
| User CPU time | 1.03 seconds |
| System CPU time | 0.02 seconds |
| Maximum resident memory | 6,536 KB (approximately 6.38 MiB) |
| Exit status | 0 (Success) |

An earlier benchmark using four older log files recorded approximately 30.75 seconds elapsed time and 110,372 KB maximum resident memory.

These are separate runs with different inputs and execution conditions, so they should not be treated as a direct performance comparison.

## 7. Unrecognized Log Handling

Log records that cannot be parsed are reported separately as unrecognized log warnings.

An older log-file test identified one malformed HTTP record containing an empty request field and HTTP status 400.

Unrecognized log warnings are kept separate from R1–R7 security alerts and are not included in the security detection evaluation metrics.

## 8. Project Structure

```text
LogWarden/
├── Logs/
│   ├── training/
│   │   ├── training.log
│   │   └── training_labels.csv
│   ├── evaluation/
│   │   ├── evaluation.log
│   │   └── evaluation_labels.csv
│   └── Old Logs/
├── Src/
│   ├── Main.cpp
│   ├── Main_backup.cpp
│   ├── event.h
│   ├── parser.cpp
│   ├── parser.h
│   ├── time_utils.cpp
│   ├── time_utils.h
│   ├── detection.cpp
│   ├── detection.h
│   ├── test_detection.cpp
│   ├── test_r2.cpp
│   ├── test_r3.cpp
│   ├── test_r4.cpp
│   ├── test_r5.cpp
│   ├── test_r6.cpp
│   └── test_r7.cpp
└── Tools/
    ├── generate_dataset.py
    └── generate_dataset_backup.py
```

## 9. Build and Run

Compile the complete application from the project root:

```bash
g++ Src/Main.cpp Src/parser.cpp Src/time_utils.cpp Src/detection.cpp -o logwarden
```

### Normal Mode

Run with one log file:

```bash
./logwarden normal Logs/training/training.log
```

Run with multiple log files:

```bash
./logwarden normal "Logs/Old Logs/"*.log
```

### Training Mode

```bash
./logwarden training Logs/training/training.log
```

### Evaluation Mode

```bash
./logwarden evaluation Logs/evaluation/evaluation.log Logs/evaluation/evaluation_labels.csv
```

Evaluation mode currently accepts one evaluation log file and its corresponding labels CSV.

### Run Individual Detection Tests

```bash
for t in test_detection test_r2 test_r3 test_r4 test_r5 test_r6 test_r7
do
    echo "========== $t =========="
    g++ Src/$t.cpp Src/detection.cpp Src/time_utils.cpp -o /tmp/$t &&
    /tmp/$t
done
```

## 10. Limitations

- Detection is rule-based and depends on configured thresholds.
- Generated evaluation results do not establish real-world detection accuracy.
- Unsupported or malformed log formats may be reported as unrecognized.
- Timestamp parsing depends on supported formats and timezone assumptions.
- Out-of-order and duplicate records may affect detection behavior.
- The system is designed for offline processing rather than continuous real-time monitoring.
- Detection rules may require threshold adjustment for different environments.

## 11. Technologies

- C++
- Standard C++ libraries
- Command-line interface
- File-based log processing
- Manual rule-based detection logic
- Time-window-based event analysis

## 12. Project Goal

LogWarden aims to provide an offline intrusion detection tool that analyzes server logs, detects suspicious patterns across multiple activity categories, and generates meaningful alerts with supporting evidence.

The project demonstrates log parsing, event normalization, rule-based intrusion detection, time-window-based analysis, alert generation, cross-log correlation, and ground-truth-based evaluation using C++.

