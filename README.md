# Network Anomaly Detector

A passive packet-metadata collector with window/flow feature extraction,
explainable rule-based and statistical alerts, and optional SQLite history.

## Project layout

```text
NIDS/
├── collector/
│   ├── capture.py
│   ├── interface_manager.py
│   └── packet_parser.py
├── features/
│   ├── flow_features.py
│   ├── packet_features.py
│   └── window_features.py
├── detection/
│   ├── engine.py
│   ├── rules.py
│   └── statistical.py
├── database/
│   ├── db.py
│   ├── repositories.py
│   └── schema.sql
├── config/
│   └── settings.py
├── tests/
├── backend/                 # reserved for a future API
├── templates/               # reserved for a future dashboard
├── static/
│   ├── css/
│   ├── images/
│   └── js/
├── requirements.txt
└── README.md
```

The backend and dashboard directories are placeholders: this project currently
provides command-line pipeline stages, not a web server or UI. Detection combines
explainable static rules with trailing-window statistical baselines. After
collecting 20 baseline windows by default, it flags unusual packet, byte,
destination, port, and connection counts using Z-scores and IQR fences. Each
window is evaluated before it can affect its own baseline.

## Setup

From the project directory:

```powershell
python -m pip install -r requirements.txt
```

Packet capture requires an authorized interface, appropriate capture
permissions, and a supported packet-capture driver (Npcap on Windows). List
available interfaces and capture metadata:

```powershell
python -c "from collector.interface_manager import list_interfaces; print(list_interfaces())"
python -m collector.capture --interface "YOUR_INTERFACE" > packets.jsonl
```

Process a saved capture into 10-second feature windows, store summarized
windows and flow records in SQLite, and optionally retain packet metadata:

```powershell
python -m features.window_features packets.jsonl --database nids.sqlite --store-packets > windows.jsonl
```

Apply the Level 1 rules and persist generated alerts in the same database:

```powershell
python -m detection.engine windows.jsonl --database nids.sqlite
```

Packet-level storage is opt-in because it can grow quickly. Omit
`--store-packets` to retain only window and flow summaries. The extractor also
supports `--window-seconds` and `--flow-idle-timeout`. The detector supports
threshold options such as `--max-packets`, `--max-bytes`, and
`--max-unique-destinations`, plus statistical options `--min-baseline-windows`,
`--baseline-history`, `--z-score-threshold`, and `--iqr-multiplier`.

Run the test suite:

```powershell
python -m unittest discover -s tests -v
```

## SQLite data

`database/schema.sql` initializes `packet_events`, `traffic_flows`,
`traffic_windows`, `anomalies`, and `baseline_stats`. Use
`database.repositories.SQLiteStorage` to store/query records and update alert
statuses. Database writes use parameterized SQL.
