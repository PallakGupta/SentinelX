# SentinelX

### AI-Assisted Security Operations Center for IT and Operational Technology

![Python](https://img.shields.io/badge/Python-3.13-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688)
![SQLite](https://img.shields.io/badge/SQLite-Database-003B57)
![AI](https://img.shields.io/badge/Local_AI-Ollama-purple)
![Tests](https://img.shields.io/badge/Tests-53%20Passing-success)
![CI](https://github.com/PallakGupta/SentinelX/actions/workflows/ci.yml/badge.svg)

SentinelX is a cybersecurity monitoring and incident management
platform that brings together Windows authentication monitoring,
industrial security simulation, threat intelligence and AI-assisted
investigation.

The project explores how security teams can investigate suspicious
authentication activity, correlate events across IT and OT
environments, prioritise industrial risks and manage incidents
through their complete investigation lifecycle.

## Why SentinelX?

A suspicious login becomes more significant when it is followed by
unexpected activity involving industrial infrastructure.

SentinelX demonstrates how a security analyst can investigate such
a sequence using authentication records, operational events,
asset criticality and supporting evidence.

The platform combines locally collected Windows authentication
events with a separate simulated industrial environment for
controlled security exercises.

## SentinelX walkthrough

The simulation starts with 12 authentication events. Nine fail, three succeed and one sequence triggers an alert.

![Authentication dashboard with the five-failure detection threshold](docs/screenshots/dashboard.png)

### From a login alert to industrial access

Five failed logins precede a successful sign-in to the plant gateway. An analyst can review the six records and request an assessment from the local AI Copilot.

![Alert 8 and its six authentication records with the AI Copilot control](docs/screenshots/investigation.png)

The same account appears in an unapproved remote access event 40 seconds later. The timing helps narrow the investigation. It does not prove who made the subsequent controller changes.

![IT and OT correlation showing the 40-second interval and five additional alerts](docs/screenshots/correlation.png)

### Prioritising the response

Six alerts affect five of the seven simulated assets. Packaging Line 01 ranks first at 85/100 after an unapproved configuration change and an unexpected shutdown.

![Industrial security overview with three critical and three high severity alerts](docs/screenshots/industrial-security.png)

<details>
<summary>View the industrial alerts and asset rankings</summary>

![Six industrial alerts ordered by time](docs/screenshots/industrial-alerts.png)

![Four highest-ranked assets with their priority and risk score](docs/screenshots/risk-ranking.png)

</details>

<details>
<summary>View the sign-in screen and activity indicators</summary>

![SentinelX sign-in screen](docs/screenshots/login.png)

![Authentication indicators for the synthetic snapshot](docs/screenshots/activity.png)

</details>

## Key Features

### Security monitoring

- Windows Security Event Log collection
- Successful and failed authentication monitoring
- Repeated login failure detection
- Suspicious authentication sequence detection
- Configurable detection thresholds
- Historical event storage and filtering
- Collector health monitoring
- MITRE ATT&CK technique mapping

### AI-assisted investigation

- Local language model integration using Ollama
- Qwen 2.5 3B
- Evidence-based incident summaries
- Investigation recommendations
- Potential false-positive identification
- Natural language queries over archived authentication events

### Threat intelligence

- AbuseIPDB integration
- IP reputation enrichment
- IP address validation
- Filtering of non-public addresses
- External API error and rate-limit handling

### Industrial security

- Simulated industrial asset inventory
- Operational event timeline
- Six industrial detection rules
- IT/OT incident correlation using synthetic data
- Explainable asset risk scoring
- Priority-based incident classification
- Operational impact assessment

### Incident management

- Incident acknowledgement and ownership
- Investigation notes
- Escalation and resolution workflows
- SLA tracking
- Mean Time to Acknowledge (MTTA)
- Mean Time to Resolve (MTTR)
- Investigation history
- PDF incident reports

### Authentication and access control

- Role-based access control
- Administrator-managed user accounts
- Password hashing using scrypt
- JWT authentication
- Server-side session revocation
- Login rate limiting
- Account disabling
- Security audit logging

## System Architecture

```mermaid
flowchart TD
    A[Windows Security Logs] --> B[PowerShell Collector]
    B --> C[Windows Event Processing]
    C --> D[SQLite Event Archive]

    E[Synthetic Login Events] --> F[Authentication Detection]
    C --> F

    G[Industrial Event Simulator] --> H[OT Detection Engine]
    E --> I[IT and OT Correlation]
    H --> I

    I --> J[Asset Risk Scoring]
    H --> J
    J --> K[Incident Management]

    F --> L[MITRE ATT&CK Mapping]
    F --> M[Threat Intelligence]

    L --> N[FastAPI Backend]
    M --> N
    K --> N
    D --> N

    N --> O[Security Dashboard]
    N --> P[PDF Reports]
    N --> Q[Local AI Copilot]

    R[Authentication and RBAC] --> N
    N --> S[Security Audit Log]
```

## Technology Stack

| Category | Technologies |
|---|---|
| Backend | Python, FastAPI, Uvicorn |
| Frontend | HTML, CSS, JavaScript |
| Database | SQLite |
| Visualisation | Native JavaScript and CSS charts |
| Local AI | Ollama, Qwen 2.5 3B |
| Threat intelligence | AbuseIPDB |
| Authentication | PyJWT, scrypt |
| Event collection | PowerShell, Windows Event Logs |
| Detection framework | MITRE ATT&CK |
| Reporting | ReportLab |
| Testing | unittest, FastAPI TestClient, pypdf |
| Continuous integration | GitHub Actions |

## Industrial Security Simulation

The industrial environment contains seven simulated assets.

| Asset | Type | Criticality |
|---|---|---|
| Packaging Line 01 | PLC | Critical |
| Filling Station 02 | PLC | Critical |
| Production Dashboard | HMI | High |
| Plant Monitoring Server | SCADA | Critical |
| Engineering Workstation | EWS | High |
| Plant Gateway | Gateway | Critical |
| Production Historian | Historian | Medium |

### Industrial detection rules

| Rule | Detection |
|---|---|
| OT-001 | Unapproved controller configuration change |
| OT-002 | Engineering access outside maintenance hours |
| OT-003 | Unexpected production shutdown |
| OT-004 | Unapproved remote access |
| OT-005 | Critical asset communication loss |
| OT-006 | Unexpected firmware modification |

## Example Investigation

The included synthetic scenario demonstrates the following sequence.

1. Five failed authentication attempts occur.
2. A successful login follows the failures.
3. Unapproved industrial remote access occurs 40 seconds later.
4. Additional industrial alerts appear in the event timeline.
5. An unapproved controller configuration change is recorded.
6. An unexpected production shutdown follows.

SentinelX correlates the authentication and gateway events,
prioritises affected assets and creates incidents for investigation.

The temporal relationship between events provides investigative
context. It does not establish causation.

### Simulation results

| Metric | Result |
|---|---:|
| Industrial assets | 7 |
| Simulated OT events | 12 |
| Industrial alerts | 6 |
| Critical alerts | 3 |
| High alerts | 3 |
| Affected assets | 5 |
| Correlated IT/OT incidents | 1 |
| Generated incident tickets | 5 |
| Highest asset risk score | 85/100 |

These results describe the included simulation dataset.

## Incident Lifecycle

```mermaid
stateDiagram-v2
    [*] --> New
    New --> Acknowledged
    Acknowledged --> Escalated
    Acknowledged --> Resolved
    Escalated --> Resolved
    Resolved --> [*]
```

### Service Level Agreements

| Priority | Acknowledgement | Resolution |
|---|---:|---:|
| P1 | 15 minutes | 1 hour |
| P2 | 30 minutes | 4 hours |
| P3 | 2 hours | 24 hours |

SLA timers begin when the simulation exercise starts.

## Installation

### Prerequisites

- Windows 10 or 11
- Python 3.13
- Git
- PowerShell
- Ollama for optional local AI functionality

### 1. Clone the repository

```powershell
git clone https://github.com/PallakGupta/SentinelX.git
cd SentinelX
```

### 2. Create a virtual environment

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### 3. Install dependencies

```powershell
python -m pip install -r requirements.txt
```

### 4. Create the first administrator

```powershell
python setup_admin.py
```

Enter a username and a password containing 15–128 characters.

The setup script skips account creation when an existing user
database already contains accounts.

### 5. Start the simulation environment

```powershell
python -m uvicorn app:app --host 127.0.0.1 --port 8002
```

Open the following pages after signing in.

| Dashboard | URL |
|---|---|
| Security Operations Center | http://127.0.0.1:8002 |
| Industrial Security | http://127.0.0.1:8002/ot |
| Incident Management | http://127.0.0.1:8002/incidents |

## Windows Event Monitoring

Windows monitoring is optional and requires permission to read
the local Windows Security event log.

Run the collector in an authorised PowerShell terminal.

```powershell
.\log_collector.ps1
```

The collector retrieves up to 500 authentication events per
snapshot and refreshes every 30 seconds.

| Event ID | Description |
|---|---|
| 4624 | Successful logon |
| 4625 | Failed logon |

After the first successful collection, open a second terminal
in the project directory.

```powershell
.\.venv\Scripts\Activate.ps1
python windows_lab.py
```

Open http://127.0.0.1:8001.

## Local AI Configuration

Install Ollama and download the configured model.

```powershell
ollama pull qwen2.5:3b
```

Verify the installation.

```powershell
ollama list
```

The local AI integration uses the Ollama service on port 11434.

AI-generated recommendations should be reviewed against the
underlying evidence before making investigation decisions.

## Threat Intelligence Configuration

Create a `.env` file in the project root.

```env
ABUSEIPDB_API_KEY=your_api_key_here
```

External reputation queries may transmit eligible IP addresses
to AbuseIPDB.

Keep API credentials private and exclude the `.env` file from
version control.

## Automated Testing

Install development dependencies.

```powershell
python -m pip install -r requirements-dev.txt
```

Run the complete test suite.

```powershell
python -m unittest -v
```

### Test coverage by module

| Module | Automated tests |
|---|---:|
| Authentication event detection | 8 |
| Advanced detection | 6 |
| Threat intelligence | 8 |
| Industrial security and incident workflows | 16 |
| Authentication and access control | 15 |
| **Total** | **53** |

GitHub Actions automatically validates dependency compatibility,
Python syntax and automated tests on pushes and pull requests
targeting the main branch.

## Project Structure

| File | Responsibility |
|---|---|
| `app.py` | Main FastAPI application |
| `windows_lab.py` | Windows monitoring environment |
| `log_collector.ps1` | Windows event collection |
| `detector.py` | Authentication detection |
| `advanced_detector.py` | Additional detection logic |
| `event_history.py` | Historical event storage |
| `mitre_mapping.py` | MITRE ATT&CK enrichment |
| `threat_intelligence.py` | IP reputation analysis |
| `ai_copilot.py` | AI-assisted investigation |
| `soc_chat.py` | Natural language event queries |
| `ot_assets.py` | Industrial asset inventory |
| `ot_simulator.py` | Industrial event simulation |
| `ot_detector.py` | OT detection and correlation |
| `risk_engine.py` | Asset risk scoring |
| `incident_engine.py` | Incident lifecycle and SLA tracking |
| `incident_api.py` | Incident management API |
| `auth.py` | Authentication and access control |
| `setup_admin.py` | First-time administrator creation |
| `audit_logger.py` | Security audit logging |
| `report_generator.py` | Authentication incident reports |
| `ot_report.py` | Industrial incident reports |

## Security and Limitations

- Designed for local cybersecurity training and research.
- Industrial assets and operational events are simulated.
- The application does not control physical industrial equipment.
- Risk scores are rule-based prioritisation indicators.
- Windows event collection requires appropriate authorisation.
- Authentication databases and collected logs must remain private.
- The application is intended for localhost deployment.
- AI-generated assessments require human verification.

SentinelX is a learning and demonstration project and has not
been validated for production industrial deployment.

## Future Development

- Additional industrial detection scenarios
- Centralised event ingestion
- Multi-host monitoring
- Expanded analytical dashboards
- Additional incident response playbooks

## Author

**Pallak Gupta**

B.Tech Computer Engineering  
Vishwakarma Institute of Technology, Pune

[GitHub Profile](https://github.com/PallakGupta)