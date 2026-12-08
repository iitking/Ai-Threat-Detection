<div align="center">

# 🛡️ AI Threat Detection

[![Python](https://img.shields.io/badge/Python-3.14+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org)
[![React](https://img.shields.io/badge/React-19-61DAFB?style=for-the-badge&logo=react&logoColor=black)](https://react.dev)
[![PyTorch](https://img.shields.io/badge/PyTorch-EE4C2C?style=for-the-badge&logo=pytorch&logoColor=white)](https://pytorch.org)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?style=for-the-badge&logo=docker)](https://www.docker.com)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE_ATT%26CK-Mapped-red?style=for-the-badge)](https://attack.mitre.org)
[![ONNX](https://img.shields.io/badge/ONNX-Runtime-005CED?style=for-the-badge&logo=onnx&logoColor=white)](https://onnxruntime.ai)
[![License: AGPLv3](https://img.shields.io/badge/License-AGPL_v3-purple?style=for-the-badge)](https://www.gnu.org/licenses/agpl-3.0)

**Production-grade AI threat detection engine that analyzes nginx access logs using a 3-model ML ensemble, real-time WebSocket streaming, and MITRE ATT&CK technique mapping.**

</div>

---

## 🚀 Why This Project Stands Out

> Most threat detection tools are either black-box SaaS or bare regex scripts. This is a **fully transparent, self-hosted, production-deployable detection engine** that combines classical rule engineering with ML anomaly detection — the same architecture pattern used at Cloudflare, Fastly, and enterprise WAF vendors.

- **Zero vendor lock-in** — runs entirely on your own infrastructure
- **Interpretable ML** — every decision traceable back to scored features and matched rules
- **MITRE ATT&CK mapped** — every detected threat linked to industry-standard tactics & techniques
- **Self-healing** — retrains on your own real-world traffic with one API call

---

## ⚙️ What It Does

| Feature | Detail |
|---|---|
| 🧠 **3-Model ML Ensemble** | Autoencoder + Random Forest + Isolation Forest exported to ONNX for fast CPU inference |
| ⚡ **4-Stage Async Pipeline** | Parse → Feature Extraction (35-dim vectors) → Score → Dispatch — all async |
| 🛡️ **Rule Engine** | ModSecurity CRS-inspired: SQLi, XSS, Log4Shell, SSRF, Command Injection, Path Traversal + more |
| 🗺️ **MITRE ATT&CK Mapping** | Each alert maps to real ATT&CK technique IDs (T1190, T1059, T1083, etc.) |
| 📡 **Real-Time WebSocket Feed** | Live threat stream with severity scoring pushed to dashboard |
| 🌍 **GeoIP Enrichment** | Source IP geo-tagged (country, city, lat/lon) on every event |
| 🔁 **Auto Retraining** | One endpoint retrains models from your own stored events — human-reviewed labels used as ground truth |
| 🐳 **Docker Sidecar** | Deploys alongside any nginx stack with zero code changes |

---

## 🏗️ Architecture

```mermaid
flowchart TD
    A["🗂️ nginx Access Logs\n(shared Docker volume)"]
    B["👁️ PollingObserver\nFile Tailer"]
    C["📥 Raw Queue\nasyncio.Queue"]

    D["⚙️ Stage 1 · Parse\nnginx combined log format\n→ ParsedLogEntry"]
    E["🔬 Stage 2 · Feature Engineering\nGeoIP Enrichment\n35-dim feature vector\nWindowed Redis aggregates"]

    F["🧠 Stage 3 · Detection"]
    F1["📏 Rule Engine\nModSecurity CRS patterns\nSQLi · XSS · Log4Shell\nSSRF · CMDi · Traversal"]
    F2["🤖 ML Ensemble\nAutoencoder 40%\nRandom Forest 40%\nIsolation Forest 20%"]
    F3["🗺️ MITRE ATT&CK Mapper\nTechnique IDs · Tactic labels\nT1190 · T1059 · T1083 ..."]

    G["📤 Stage 4 · Dispatch\nBlend score · Classify severity"]
    H["🗄️ PostgreSQL 18\nThreat events + MITRE data\nAlembic migrations"]
    I["📡 Redis Pub/Sub\nALERTS_CHANNEL"]
    J["🔴 WebSocket Hub\n/ws/alerts\nReal-time broadcast"]
    K["🖥️ React 19 Dashboard\nLive threat feed\nSeverity heatmap\nMITRE panel"]

    A --> B --> C --> D --> E --> F
    F --> F1
    F --> F2
    F --> F3
    F1 --> G
    F2 --> G
    F3 --> G
    G --> H
    G --> I
    I --> J --> K
    H --> K

    classDef stage fill:#1e293b,stroke:#3b82f6,color:#e2e8f0
    classDef storage fill:#1e293b,stroke:#10b981,color:#e2e8f0
    classDef ml fill:#1e293b,stroke:#f59e0b,color:#e2e8f0
    classDef ui fill:#1e293b,stroke:#8b5cf6,color:#e2e8f0

    class D,E,G stage
    class H,I storage
    class F1,F2,F3 ml
    class J,K ui
```

**Threat Score Thresholds:**
- 🔴 **HIGH** `≥ 0.7` — stored, WebSocket alert, block recommended
- 🟡 **MEDIUM** `0.5–0.7` — stored, monitored
- 🟢 **LOW** `< 0.5` — logged for pattern analysis

---

## 🧪 ML Pipeline

Models auto-train at first startup on synthetic attack patterns and are exported to **ONNX** for runtime-agnostic fast inference.

**Validation gates enforce before deployment:**
- F1 Score `≥ 0.80`
- PR-AUC `≥ 0.85`

**Retraining (`POST /models/retrain`) pulls from real events:**
- Human-reviewed events → used as ground truth labels
- Unreviewed events → score-based heuristics
- Insufficient data → synthetic samples fill the gap

---

## 🚦 Quick Start

```bash
git clone https://github.com/CarterPerez-dev/Cybersecurity-Projects.git
cd PROJECTS/advanced/ai-threat-detection
cp .env.example .env
docker compose -f dev.compose.yml up -d
```

> First startup ~2 min while models train. Subsequent starts are instant (models persist to volume).

Visit **`http://localhost:46969`** for the dashboard.

**Simulate attacks to see detections fire in real time:**
```bash
docker compose -f dev-log/compose.yml up -d
python dev-log/simulate.py mixed -n 100
```
Attack modes: `normal`, `sqli`, `xss`, `traversal`, `cmdi`, `log4shell`, `ssrf`, `scanner`, `flood`, `mixed`

> [!TIP]
> Uses [`just`](https://github.com/casey/just) as a command runner — type `just` to see all commands.
> Install: `curl -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`

---

## 📡 API Reference

| Endpoint | Description |
|---|---|
| `GET /health` | Health check |
| `GET /stats` | Threat statistics and severity breakdown |
| `GET /threats` | Paginated threat events with MITRE ATT&CK data |
| `GET /models/status` | Active models, detection mode, metrics |
| `POST /models/retrain` | Trigger retraining from stored events |
| `POST /ingest/batch` | Manual log line ingestion |
| `WS /ws/alerts` | Real-time threat alert stream |

> All endpoints except `/health` and WebSocket require `X-API-Key` header.

---

## 🛠️ Tech Stack

| Layer | Technologies |
|---|---|
| **Backend** | FastAPI (async), PostgreSQL 18, Redis 7.4, ONNX Runtime, PyTorch, scikit-learn, MLflow |
| **Frontend** | React 19, TypeScript, Vite, Sass, TanStack Query, Zustand |
| **ML** | Autoencoder, Random Forest, Isolation Forest → ONNX export |
| **Infra** | Docker Compose, multi-stage builds, shared volume log tailing |

---

## 📚 Learn Modules

| Module | Topic |
|---|---|
| [00 - Overview](learn/00-OVERVIEW.md) | Prerequisites and quick start |
| [01 - Concepts](learn/01-CONCEPTS.md) | Anomaly detection theory, ML-based WAFs |
| [02 - Architecture](learn/02-ARCHITECTURE.md) | Async pipeline and ensemble scoring deep-dive |
| [03 - Implementation](learn/03-IMPLEMENTATION.md) | Line-by-line code walkthrough |
| [04 - Challenges](learn/04-CHALLENGES.md) | GeoIP blocking, custom rules, active learning |

---

## 👨‍💻 Author

<div align="center">

<a href="https://github.com/iitking">
  <img src="https://github.com/iitking.png" width="110" height="110" style="border-radius:50%" alt="Nivesh Kumar Meena" />
</a>

### **Nivesh Kumar Meena**

**AI Architect · MLOps Engineer** | B.Tech Electrical Engineering, **IIT Roorkee**

*Building agentic AI systems, RAG pipelines and production-ready ML.*

<a href="https://www.linkedin.com/in/nivesh-kumar-meena-a31465221/"><img src="https://img.shields.io/badge/LinkedIn-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white" alt="LinkedIn" /></a>
<a href="https://github.com/iitking"><img src="https://img.shields.io/badge/GitHub-181717?style=for-the-badge&logo=github&logoColor=white" alt="GitHub" /></a>
<a href="mailto:niveshkr149@gmail.com"><img src="https://img.shields.io/badge/Email-D14836?style=for-the-badge&logo=gmail&logoColor=white" alt="Email" /></a>

<br/><br/>

⭐ **If you found this project useful, please give it a star!** ⭐

<sub>Open to AI/ML engineering opportunities and collaborations.</sub>

</div>

---

<div align="center">
  <sub>Made with ❤️ by <a href="https://github.com/iitking">Nivesh Kumar Meena</a> · © 2026 · AGPL-3.0 License</sub>
</div>
