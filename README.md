# Config Inspector

### by mrachcore

<p align="center">
  <img src="assets/logo.png" width="240">
</p>

<p align="center">
  <b>Local configuration analysis & validation dashboard built with Python and Streamlit.</b>
</p>

<p align="center">
  Modern sysadmin-style tooling for config inspection, security checks and risk reporting.
</p>

---

# 📌 Overview

Config Inspector is a lightweight local dashboard designed to analyze configuration files, detect risky settings, validate config structure, and generate simple security-oriented reports.

The application helps inspect uploaded config files such as:

* `.env`
* `.json`
* `.yaml`
* `.ini`
* `.cfg`
* `.conf`

and highlights possible security or configuration issues inside a clean modern dashboard interface.

This project was created as part of my learning journey during my Ausbildung as a Fachinformatiker für Systemintegration.

The application runs fully locally and does not require:

* cloud services
* paid APIs
* databases
* Docker
* external infrastructure

All analysis is performed locally on uploaded files only.

---

# ✨ Features

## 🖥 Dashboard

* Modern overview page
* Config inspection workflow explanation
* Professional internal-tool style UI
* Clean metric cards and navigation

---

## 📂 Upload Config

* Upload local config files
* Detect file type automatically
* Preview raw config content
* Load included sample configs
* File metadata overview

---

## 🧩 Structure Viewer

* JSON validation
* YAML validation
* INI/CFG parsing
* ENV variable parsing
* Generic key=value detection
* Friendly error handling for invalid files

---

## 🔐 Security Checks

Detect risky settings such as:

* Debug mode enabled
* Development environments
* Weak/default passwords
* Hardcoded secrets
* Public access enabled
* SSL/TLS disabled
* Empty secret values

Severity levels:

* INFO
* WARNING
* HIGH
* CRITICAL

---

## ⚠ Risk Overview

* Simple risk scoring system
* Severity distribution
* Overall configuration risk level
* Findings overview table
* Risk summary metrics

---

## 📑 Reports

* Generate local config inspection reports
* TXT report export
* CSV export for findings
* Security findings summary

---

# 🛠 Tech Stack

| Technology   | Purpose            |
| ------------ | ------------------ |
| Python       | Core language      |
| Streamlit    | Dashboard UI       |
| pandas       | Tables & reporting |
| PyYAML       | YAML parsing       |
| configparser | INI parsing        |
| regex        | Pattern detection  |
| pathlib      | File handling      |

---

# 🎨 UI Design

The interface is inspired by:

* modern internal IT dashboards
* infrastructure validation tools
* security audit panels
* sysadmin workflows

### Design Highlights

* Dark mode only
* Professional dashboard layout
* Soft glass-like cards
* Terminal-style preview sections
* Severity badges
* Responsive layout
* Modern typography
* Cyber-inspired accent colors

---

# 🚀 Installation & Setup

## Requirements

* Python 3.10 or newer recommended
* Local laptop or desktop
* Internet access only for installing Python packages

---

## Clone Repository

```bash id="lbbjlwm"
git clone https://github.com/mrachcore/config-inspector.git
```

---

## Open Project Folder

```bash id="jlwm2r"
cd config-inspector
```

---

## Create Virtual Environment

```bash id="jlwm8n"
python -m venv .venv
```

---

## Activate Virtual Environment

### Windows

```bash id="jlwm4x"
.venv\Scripts\activate
```

### Linux/macOS

```bash id="jlwm7u"
source .venv/bin/activate
```

---

## Install Dependencies

```bash id="jlwm5f"
pip install -r requirements.txt
```

---

# ▶ Run The App

```bash id="jlwm1v"
streamlit run app.py
```

Streamlit will print a local URL, usually:

```text id="jlwm3h"
http://localhost:8501
```

Open that URL in your browser.

---

# 📂 Project Structure

```text id="jlwm9m"
config-inspector/
│
├── app.py
├── requirements.txt
├── README.md
│
├── assets/
│   └── logo.png
│
├── sample_configs/
│   ├── sample.env
│   ├── sample.json
│   ├── sample.yaml
│   └── sample.ini
│
├── screenshots/
│   ├── dashboard.png
│   ├── upload-config.png
│   ├── structure-viewer.png
│   ├── security-checks.png
│   ├── risk-overview.png
│   └── reports.png
│
└── utils/
    ├── config_parser.py
    ├── security_checks.py
    └── report_generator.py
```

---

# 📸 Screenshots

## Dashboard

![Dashboard](screenshots/dashboard.png)

---

## Upload Config

![Upload Config](screenshots/upload-config.png)

---

## Structure Viewer

![Structure Viewer](screenshots/structure-viewer.png)

---

## Security Checks

![Security Checks](screenshots/security-checks.png)

---

## Risk Overview

![Risk Overview](screenshots/risk-overview.png)

---

## Reports

![Reports](screenshots/reports.png)

---

# 📄 Sample Config Files

The project includes example configuration files inside:

```text id="jlwm0s"
sample_configs/
```

Included examples:

* sample.env
* sample.json
* sample.yaml
* sample.ini

These files contain fictional insecure settings for testing and demonstration purposes only.

Example findings:

* weak passwords
* debug mode enabled
* public access enabled
* development environment settings
* hardcoded secrets

---

# 🎯 Purpose of This Project

This project was built to:

* improve Python skills
* learn config parsing workflows
* practice security-oriented validation logic
* understand common configuration risks
* build realistic sysadmin tooling
* create a professional portfolio project

---

# 📚 What I Learned

* Config file parsing
* JSON/YAML validation
* Regex-based security checks
* Streamlit dashboard development
* Risk scoring systems
* Report generation
* Error handling
* Building beginner-friendly tooling

---

# 🔮 Future Improvements

Possible future additions:

* TOML support
* XML config support
* Docker compose inspection
* Kubernetes YAML validation
* Rule customization
* Advanced secret detection
* Config comparison mode
* PDF report export

---

# 📝 Notes

* All analysis is performed locally.
* No uploaded files leave the machine.
* The application does not connect to production systems.
* Invalid configs are handled gracefully where possible.
* Example configs are fictional and intended only for testing.

---

# 👨‍💻 Author

### mrachcore

> Code. Connect. Control.

---

# 🌐 GitHub

Repository:

```text id="jlwm6q"
https://github.com/mrachcore/config-inspector
```

---

# ⚠ Disclaimer

This tool was created for educational and portfolio purposes.

Use responsibly and only with configuration files you are authorized to analyze.
