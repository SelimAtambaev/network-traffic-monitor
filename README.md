\# Network Traffic Monitor \& Alert System



A lightweight, real-time network monitoring tool built in Python to analyze active TCP/IP connections, detect potentially suspicious activity, and provide visibility into system-level network behavior.



\---



\## Overview



This project was developed to better understand how applications communicate over a network at the system level. The tool inspects live network connections and maps them directly to running processes, showing how data flows between local and external endpoints.



It highlights potentially risky activity by identifying external connections and commonly abused ports, while also logging all activity for later analysis. The goal is not to replace enterprise tools, but to demonstrate how core monitoring and alerting concepts work in practice.



\---



\## Key Features



\* Real-time monitoring of TCP/IP connections

\* Process-to-network mapping (which application is using the network)

\* Detection of external IP communication

\* Identification of suspicious ports

\* Alert-only mode for focused security monitoring

\* Structured CSV logging for analysis

\* Top processes summary (basic traffic analysis)

\* Clean, modular project architecture



\---



\## Example Output



```

Process         LIP           LP    RIP           RP    St     Alert

\----------------------------------------------------------------------

chrome.exe      10.250...     52519 172.64...     443   ESTAB  \[External]

Code.exe        10.250...     59922 4.249...      443   ESTAB  \[External]

svchost.exe     0.0.0.0       135   -             -     LISTEN

```



\---



\## Key Insights



While testing the tool with real applications:



\* Most user applications communicate over HTTPS (port 443)

\* External connections are frequent and expected for modern apps

\* System processes (e.g., `svchost.exe`) handle a large portion of network activity

\* Localhost (`127.0.0.1`) is commonly used for internal communication

\* Even simple monitoring can reveal patterns in application behavior



\---



\## Use Case



This tool can be used to observe network activity in a controlled environment, helping to:



\* Understand how applications interact with the network

\* Identify unexpected external connections

\* Troubleshoot network-related issues

\* Explore basic security monitoring techniques



\---



\## Tech Stack



\* Python

\* psutil (system and network inspection)

\* CSV (logging and data storage)

\* Command-line interface (CLI)



\---



\## Project Structure



```

network-traffic-monitor/

├── src/

│   ├── monitor.py

│   ├── config.py

│   └── utils.py

├── logs/

│   └── sample\_network\_log.csv

├── screenshots/

│   └── output.png

├── README.md

├── requirements.txt

└── .gitignore

```



\---



\## How to Run



Install dependencies:



```

pip install -r requirements.txt

```



Run a single scan:



```

python src/monitor.py once

```



Run continuous monitoring:



```

python src/monitor.py live

```



Run alert-only mode:



```

python src/monitor.py alert

```



\---



\## Screenshot



!\[Monitor Output](screenshots/output.png)



\---



\## What I Learned



\* How TCP/IP connections are represented at the system level

\* How to map processes to network activity

\* How to design simple alert detection logic

\* How to structure Python projects in a clean, modular way

\* How to analyze real network behavior from everyday applications



\---



\## Future Improvements



\* Add filtering by process name or port

\* Introduce alert severity levels

\* Export logs to a database

\* Build a web-based dashboard

\* Test within a virtual enterprise lab environment



\---



\## Author



Selim Atambaev



